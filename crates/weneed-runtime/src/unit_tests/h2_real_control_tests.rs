// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Four finite REAL Reality/H2 parent controls. This deliberately is not a
//! Core/SOCKS/VLESS, XMUX, reliable-ACK or target-application qualification.
use super::*;
use crate::H2ControlFrameReport;
use crate::xhttp_h2_connection::real_control_gate::{Action, ControlGate, Snapshot};
use crate::xhttp_h2_parent::asynchronous::{
    AsyncH2Body, NativeH2ParentPool, NativeH2ParentRegistry, NativeH2RegistryReport,
};
use crate::xhttp_h2_parent::{
    H2ParentWorkerRegistry, H2RequestCancellation, H2StreamingBody, H2StreamingOpenError,
    RealityH2PacketParentPool,
};
use http::{Method, Request};
use weneed_transport_core::PacketParent;

fn fail(value: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    Reset,
    GoAway,
}
#[derive(Debug)]
struct Facts {
    case: Case,
    at_action: H2ControlFrameReport,
    new_request_attempts: usize,
    old_parent_open_failure: Option<H2StreamingOpenError>,
    reset_error: Option<String>,
    a_tail: Vec<u8>,
    b_tail: Option<Vec<u8>>,
    c: Vec<u8>,
}
fn request(gate: &ControlGate, label: char) -> Request<()> {
    Request::builder()
        .method(Method::GET)
        .uri(format!("https://www.microsoft.com{}{label}", gate.path()))
        .body(())
        .unwrap()
}
fn typed_remote_reset(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<h2::Error>())
        .is_some_and(|error| {
            error.is_remote()
                && error.is_reset()
                && !error.is_go_away()
                && error.reason() == Some(h2::Reason::CANCEL)
        })
}
fn require_observation(report: &H2ControlFrameReport, gate: &ControlGate, case: Case) -> bool {
    let state = gate.snapshot();
    if state.requests.len() < 2 {
        return false;
    }
    match case {
        Case::Reset => report.received.last_rst.is_some_and(|fact| {
            fact.stream_id == state.requests[1].stream
                && fact.error_code == 8
                && fact.connection_id != 0
        }),
        Case::GoAway => {
            let last = state
                .requests
                .iter()
                .filter(|fact| fact.connection == 1)
                .map(|fact| fact.stream)
                .max();
            // Ignore graceful's preliminary MAX_STREAM_ID GOAWAY. Wait for the
            // real final last-stream-id after h2's PING/ACK synchronization.
            report.received.last_goaway.is_some_and(|fact| {
                fact.error_code == 0
                    && fact.goaway_last_stream_id == last
                    && fact.connection_id != 0
            })
        }
    }
}
fn sync_observation(
    workers: &H2ParentWorkerRegistry,
    gate: &ControlGate,
    case: Case,
    deadline: Instant,
) -> io::Result<H2ControlFrameReport> {
    let until = (Instant::now() + OBSERVE).min(deadline);
    loop {
        let report = workers.control_frame_report();
        if require_observation(&report, gate, case) {
            return Ok(report);
        }
        if Instant::now() >= until {
            return Err(fail("real control frame observation deadline"));
        }
        thread::sleep(fixture::POLL);
    }
}
async fn native_observation(
    registry: &NativeH2ParentRegistry,
    gate: &ControlGate,
    case: Case,
    deadline: Instant,
) -> io::Result<H2ControlFrameReport> {
    let until = (Instant::now() + OBSERVE).min(deadline);
    loop {
        let report = registry.snapshot().control_frames;
        if require_observation(&report, gate, case) {
            return Ok(report);
        }
        if Instant::now() >= until {
            return Err(fail("real control frame observation deadline"));
        }
        tokio::time::sleep(fixture::POLL).await;
    }
}
fn sync_prefix(body: &mut H2StreamingBody, expected: &[u8], deadline: Instant) -> io::Result<()> {
    let mut bytes = vec![0; expected.len()];
    let mut offset = 0;
    while offset < bytes.len() {
        let n = body.read_with_cancellations(&mut bytes[offset..], Some(deadline), &[])?;
        require(n != 0, "premature prefix EOF")?;
        offset += n;
    }
    require(bytes == expected, "prefix bytes differ")
}
fn sync_tail(body: &mut H2StreamingBody, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 32];
    loop {
        let n = body.read_with_cancellations(&mut buffer, Some(deadline), &[])?;
        if n == 0 {
            return Ok(bytes);
        }
        require(bytes.len() + n <= 32, "unexpected excess body bytes")?;
        bytes.extend_from_slice(&buffer[..n]);
    }
}
async fn native_prefix(body: &mut AsyncH2Body, expected: &[u8]) -> io::Result<()> {
    let mut bytes = vec![0; expected.len()];
    let mut offset = 0;
    while offset < bytes.len() {
        let n = body.read(&mut bytes[offset..]).await?;
        require(n != 0, "premature prefix EOF")?;
        offset += n;
    }
    require(bytes == expected, "prefix bytes differ")
}
async fn native_tail(body: &mut AsyncH2Body) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 32];
    loop {
        let n = body.read(&mut buffer).await?;
        if n == 0 {
            return Ok(bytes);
        }
        require(bytes.len() + n <= 32, "unexpected excess body bytes")?;
        bytes.extend_from_slice(&buffer[..n]);
    }
}
fn sync_open(
    pool: &RealityH2PacketParentPool,
    gate: &ControlGate,
    label: char,
    parent: PacketParent,
    deadline: Instant,
) -> io::Result<Result<H2StreamingBody, H2StreamingOpenError>> {
    let pending = pool
        .stage_streaming_request_with_deadline(
            parent,
            request(gate, label),
            Duration::from_secs(8),
            Some(deadline),
        )
        .map_err(fail)?;
    match pending.wait() {
        Ok(response) => {
            require(response.status() == 200, "unexpected H2 response status")?;
            Ok(Ok(response.into_body()))
        }
        Err(error) => Ok(Err(error)),
    }
}
async fn native_open(
    pool: &NativeH2ParentPool,
    gate: &ControlGate,
    label: char,
    parent: PacketParent,
    deadline: Instant,
) -> io::Result<Result<AsyncH2Body, H2StreamingOpenError>> {
    let pending = pool
        .stage_streaming_request(
            parent,
            request(gate, label),
            Duration::from_secs(8),
            H2RequestCancellation::single(CancellationToken::new()),
            Some(deadline),
        )
        .await
        .map_err(fail)?;
    match pending.wait().await {
        Ok(response) => {
            require(response.status == 200, "unexpected H2 response status")?;
            Ok(Ok(response.body))
        }
        Err(error) => Ok(Err(error)),
    }
}
fn no_accepted_c(gate: &ControlGate) -> io::Result<()> {
    require(
        !gate
            .snapshot()
            .requests
            .iter()
            .any(|fact| fact.label == b'C'),
        "failed request has a peer admission; no fresh retry is allowed",
    )
}
fn verify_facts(facts: &Facts, state: &Snapshot, native: bool) -> io::Result<()> {
    require(
        !state.invalid && state.requests.len() == 3,
        "script identity/population invalid",
    )?;
    require(
        state.requests[0].label == b'A'
            && state.requests[1].label == b'B'
            && state.requests[2].label == b'C',
        "unexpected request order",
    )?;
    require(
        state.requests[0].connection == 1 && state.requests[1].connection == 1,
        "A/B were not actual sibling streams",
    )?;
    require(
        state.requests[0].stream != state.requests[1].stream,
        "sibling streams share an invalid ID",
    )?;
    require(
        facts.a_tail == b"A-tail" && facts.c == b"C-prefixC-tail",
        "actual body bytes/EOF differ",
    )?;
    let expected = if facts.case == Case::Reset { 1 } else { 2 };
    require(
        state.connections == expected && state.requests[2].connection == expected,
        "new admission reused an illegal old parent or failed reuse after RST",
    )?;
    match facts.case {
        Case::Reset => {
            require(
                facts.reset_error.is_some()
                    && facts.b_tail.is_none()
                    && facts.new_request_attempts == 1,
                "RST typed failure/admission differs",
            )?;
            require(
                state.reset_stream == Some(state.requests[1].stream),
                "RST acted on wrong real stream",
            )?;
        }
        Case::GoAway => {
            require(
                state.graceful_called && facts.b_tail.as_deref() == Some(&b"B-tail"[..]),
                "GOAWAY damaged previously admitted sibling",
            )?;
            require(
                matches!(
                    (facts.new_request_attempts, facts.old_parent_open_failure),
                    (1, None) | (2, Some(H2StreamingOpenError::ConnectionLost))
                ),
                "unexpected post-GOAWAY admission branch",
            )?;
        }
    }
    // Registration starts at zero in the real Native endpoint registry.
    let observed = if facts.case == Case::Reset {
        facts.at_action.received.last_rst
    } else {
        facts.at_action.received.last_goaway
    }
    .unwrap();
    if native {
        require(
            observed.owner_id == 0,
            "first real Native owner binding differs",
        )?;
    }
    require(
        facts.at_action.received.malformed_control_headers == 0
            && facts.at_action.received.client_preface_mismatches == 0,
        "observer structural anomaly",
    )
}
fn verify_server(report: &fixture::FixtureReport, state: &Snapshot) -> io::Result<()> {
    require(
        report.targets == 0,
        "transport fixture unexpectedly dialed a TCP application target",
    )?;
    require(
        report.server.server().is_some_and(|s| {
            s.handshake_failures() == 0
                && s.authenticated_failed() == 0
                && s.fallback_started() == 0
                && s.worker_panics() == 0
        }),
        "Reality server authentication/owner failure",
    )?;
    require(
        report.server.h2().parents_failed() == 0
            && report.server.h2().accepted_requests() == 3
            && report.server.h2().completed_requests() == 3
            && report.server.h2().drain_timeouts() == 0,
        "real H2 peer population/drain failure",
    )?;
    require(
        usize::try_from(state.connections) == Ok(report.observations)
            && state.script_owners_returning == state.connections,
        "Reality observation/held server owners differ",
    )
}

fn run_sync(case: Case) {
    let gate = ControlGate::register().unwrap();
    let fixture = Fixture::start_control_transport(gate.path()).unwrap();
    let (connector, address) = fixture.control_connector().unwrap();
    let stop = CancellationToken::new();
    let workers = H2ParentWorkerRegistry::new();
    let pool = RealityH2PacketParentPool::new_with_context(
        connector,
        address,
        None,
        stop.clone(),
        workers.clone(),
    );
    let deadline = Instant::now() + IO;
    let outcome: io::Result<Facts> = (|| {
        let mut a =
            sync_open(&pool, &gate, 'A', PacketParent::Existing, deadline)?.map_err(fail)?;
        let mut b =
            sync_open(&pool, &gate, 'B', PacketParent::Existing, deadline)?.map_err(fail)?;
        sync_prefix(&mut a, b"A-prefix", deadline)?;
        sync_prefix(&mut b, b"B-prefix", deadline)?;
        let before = workers.control_frame_report();
        require(
            before.received.complete_rst_frames == 0 && before.received.complete_goaway_frames == 0,
            "unexpected pre-trigger control frame",
        )?;
        gate.command(if case == Case::Reset {
            Action::ResetB
        } else {
            Action::GoAway
        })?;
        let at_action = sync_observation(&workers, &gate, case, deadline)?;
        let mut reset_error = None;
        let mut attempts = 1;
        let mut failed = None;
        if case == Case::Reset {
            let error = b
                .read_with_cancellations(&mut [0; 1], Some(deadline), &[])
                .err()
                .ok_or_else(|| fail("RST must surface to the real response consumer"))?;
            require(
                typed_remote_reset(&error),
                "response consumer did not receive the actual remote H2 CANCEL reset",
            )?;
            reset_error = Some(format!("{error:?}"));
        }
        let mut c = match sync_open(&pool, &gate, 'C', PacketParent::Existing, deadline)? {
            Ok(body) => body,
            Err(H2StreamingOpenError::ConnectionLost) if case == Case::GoAway => {
                no_accepted_c(&gate)?;
                attempts = 2;
                failed = Some(H2StreamingOpenError::ConnectionLost);
                sync_open(&pool, &gate, 'C', PacketParent::Fresh, deadline)?.map_err(fail)?
            }
            Err(error) => return Err(fail(error)),
        };
        let c = sync_tail(&mut c, deadline)?;
        gate.command(Action::Release)?;
        let a_tail = sync_tail(&mut a, deadline)?;
        let b_tail = if case == Case::GoAway {
            Some(sync_tail(&mut b, deadline)?)
        } else {
            None
        };
        Ok(Facts {
            case,
            at_action,
            new_request_attempts: attempts,
            old_parent_open_failure: failed,
            reset_error,
            a_tail,
            b_tail,
            c,
        })
    })();
    drop(pool);
    stop.cancel();
    let joined = workers.join_all(Instant::now() + Duration::from_secs(5), fixture::POLL);
    let control = workers.control_frame_report();
    let active = workers.active_count();
    let admitted = workers.admitted_count();
    let server = fixture.finish();
    let state = gate.snapshot();
    eprintln!(
        "OBS42_REAL_SYNC case={case:?} outcome={outcome:?} controls={control:?} script={state:?} joined={joined:?} active={active} admitted={admitted} server={server:?}"
    );
    let facts = outcome.unwrap();
    joined.unwrap();
    verify_facts(&facts, &state, false).unwrap();
    verify_server(&server.unwrap(), &state).unwrap();
    assert_eq!(active, 0);
    assert_eq!(admitted as u64, state.connections);
    assert_eq!(control.io_instances_attached, state.connections);
    assert_eq!(
        control.io_instances_drop_started,
        control.io_instances_attached
    );
}

fn run_native(case: Case) {
    let gate = ControlGate::register().unwrap();
    let fixture = Fixture::start_control_transport(gate.path()).unwrap();
    let (connector, address) = fixture.control_connector().unwrap();
    let mut driver = Fixture::driver().unwrap();
    let stop = CancellationToken::new();
    let (outcome, report) = driver.block_on(async {
        let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
        let pool =
            NativeH2ParentPool::new_lazy(connector, address, None, stop.clone(), registry.clone());
        let deadline = Instant::now() + IO;
        let outcome: io::Result<Facts> = async {
            let mut a = native_open(&pool, &gate, 'A', PacketParent::Existing, deadline)
                .await?
                .map_err(fail)?;
            let mut b = native_open(&pool, &gate, 'B', PacketParent::Existing, deadline)
                .await?
                .map_err(fail)?;
            native_prefix(&mut a, b"A-prefix").await?;
            native_prefix(&mut b, b"B-prefix").await?;
            let before = registry.snapshot().control_frames;
            require(
                before.received.complete_rst_frames == 0
                    && before.received.complete_goaway_frames == 0,
                "unexpected pre-trigger control frame",
            )?;
            gate.command(if case == Case::Reset {
                Action::ResetB
            } else {
                Action::GoAway
            })?;
            let at_action = native_observation(&registry, &gate, case, deadline).await?;
            let mut reset_error = None;
            let mut attempts = 1;
            let mut failed = None;
            if case == Case::Reset {
                let error = b
                    .read(&mut [0; 1])
                    .await
                    .err()
                    .ok_or_else(|| fail("RST must surface to the real response consumer"))?;
                require(
                    typed_remote_reset(&error),
                    "response consumer did not receive the actual remote H2 CANCEL reset",
                )?;
                reset_error = Some(format!("{error:?}"));
            }
            let mut c =
                match native_open(&pool, &gate, 'C', PacketParent::Existing, deadline).await? {
                    Ok(body) => body,
                    Err(H2StreamingOpenError::ConnectionLost) if case == Case::GoAway => {
                        no_accepted_c(&gate)?;
                        attempts = 2;
                        failed = Some(H2StreamingOpenError::ConnectionLost);
                        native_open(&pool, &gate, 'C', PacketParent::Fresh, deadline)
                            .await?
                            .map_err(fail)?
                    }
                    Err(error) => return Err(fail(error)),
                };
            let c = native_tail(&mut c).await?;
            gate.command(Action::Release)?;
            let a_tail = native_tail(&mut a).await?;
            let b_tail = if case == Case::GoAway {
                Some(native_tail(&mut b).await?)
            } else {
                None
            };
            Ok(Facts {
                case,
                at_action,
                new_request_attempts: attempts,
                old_parent_open_failure: failed,
                reset_error,
                a_tail,
                b_tail,
                c,
            })
        }
        .await;
        drop(pool);
        stop.cancel();
        let report = registry.shutdown().await;
        (outcome, report)
    });
    let driver_report = driver.shutdown();
    let server = fixture.finish();
    let state = gate.snapshot();
    eprintln!(
        "OBS42_REAL_NATIVE case={case:?} outcome={outcome:?} registry={report:?} script={state:?} driver={driver_report:?} server={server:?}"
    );
    verify_native_terminal(&report, &state).unwrap();
    let facts = outcome.unwrap();
    verify_facts(&facts, &state, true).unwrap();
    verify_server(&server.unwrap(), &state).unwrap();
    assert!(driver_clean(&driver_report.unwrap()));
}
fn verify_native_terminal(report: &NativeH2RegistryReport, state: &Snapshot) -> io::Result<()> {
    require(
        report.is_quiescent()
            && report.parent_panics == 0
            && report.request_panics == 0
            && report.connection_errors == 0,
        "original Native parent/request/connection join failed",
    )?;
    require(
        report.reality_authenticated_connections == state.connections
            && report.h2_connections == state.connections,
        "real authenticated physical population differs",
    )?;
    require(
        report.control_frames.io_instances_attached == state.connections
            && report.control_frames.io_instances_drop_started == state.connections,
        "observer wrappers not reclaimed after original joins",
    )
}

#[test]
fn real_sync_reality_h2_rst_after_headers_preserves_sibling_and_parent_admission() {
    run_sync(Case::Reset);
}
#[test]
fn real_native_reality_h2_rst_after_headers_preserves_sibling_and_parent_admission() {
    run_native(Case::Reset);
}
#[test]
fn real_sync_reality_h2_goaway_last_stream_preserves_sibling_and_fresh_admission() {
    run_sync(Case::GoAway);
}
#[test]
fn real_native_reality_h2_goaway_last_stream_preserves_sibling_and_fresh_admission() {
    run_native(Case::GoAway);
}
