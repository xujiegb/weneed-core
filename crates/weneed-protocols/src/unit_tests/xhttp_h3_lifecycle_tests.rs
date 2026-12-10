// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Direct stream retirement regressions: a live QUIC parent is never the cleanup mechanism.

use super::*;
use weneed_h3_transport::{h3, h3_quinn, quinn};

#[path = "xhttp_h3_admission_tests.rs"]
mod admission;

#[path = "xhttp_h3_handshake_tests.rs"]
mod handshake;

use admission::{
    ApplicationProbe, ReliableTrace, close_fixture, independent_request_on_parent,
    open_raw_request, take_application_bounded, within_wire,
};

const REQUEST_RETIRE_BUDGET: Duration = Duration::from_secs(2);

struct RawDownlink {
    island: Arc<tokio::runtime::Runtime>,
    drive: Arc<crate::xhttp_h3_client::H3DriveLock>,
    connection: quinn::Connection,
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
}

fn start_recovery_harness() -> Harness {
    let plan = parse_xhttp_json(
        r#"{"mode":"packet-up","path":"/xhttp/","scMaxEachPostBytes":131072,"scMaxBufferedPosts":30}"#,
    )
    .unwrap();
    let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()]).unwrap();
    let certificate = CertificateDer::from(certified.cert);
    let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server_config = tls::server_config(vec![certificate.clone()], key.into()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let server = XhttpH3PacketServerEndpoint::spawn_with_recovery_timeout_for_test(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        &plan,
        server_config,
        Duration::from_millis(25),
    )
    .unwrap();
    Harness { server, roots }
}

fn drain_retiring_request(
    raw: RawDownlink,
    observer: crate::XhttpH3PacketEndpointObserver,
    deadline: tokio::time::Instant,
    cancelled: bool,
    expected: &'static [u8],
) -> Result<(), String> {
    blocking(move || {
        let RawDownlink {
            island,
            drive,
            connection,
            mut stream,
        } = raw;
        drive_block_on(&island, &drive, async {
            let stream_id = stream.id();
            let stop_tx_before = connection.stats().frame_tx.stop_sending;
            if cancelled {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            } else {
                let bytes = within_wire(
                    deadline,
                    "normal reliable response drain",
                    weneed_h3_transport::client::recv_full_body(&mut stream),
                )
                .await?
                .map_err(|error| format!("normal reliable response drain: {error:?}"))?;
                let mut trace = ReliableTrace::new();
                trace.append(&bytes)?;
                trace.finish(expected)?;
            }
            let completed = observer.snapshot().accepted_requests;
            within_wire(
                deadline,
                "request retirement",
                observer.wait_completed_requests(completed),
            )
            .await
            .map_err(|error| {
                format!(
                    "{error}; stream={stream_id:?}; stop_tx_before={stop_tx_before}; stop_tx_after={}; quic_close={:?}; observer={:?}",
                    connection.stats().frame_tx.stop_sending,
                    connection.close_reason(),
                    observer.snapshot(),
                )
            })?;
            if connection.close_reason().is_some()
                || observer.snapshot().accepted_connections != 1
                || observer.snapshot().transport.requests != 0
            {
                return Err("request retirement lost QUIC or retained request leases".to_owned());
            }
            if cancelled {
                println!(
                    "R21_B_STOP|stream={stream_id:?}|code={:?}|stop_tx_before={stop_tx_before}|stop_tx_after={}|quic_alive=true|request_leases=zero",
                    h3::error::Code::H3_REQUEST_CANCELLED,
                    connection.stats().frame_tx.stop_sending,
                );
            }
            Ok(())
        })
    })
}

async fn exercise_retirement(
    harness: &Harness,
    pool: &H3SharedPool,
    cancelled: bool,
) -> Result<(), String> {
    const PAYLOAD: &[u8] = b"owned-buffered-data";
    let observer = harness.server.observer();
    let raw = admission::open_initial_downlink(harness, pool, "retirement-live-parent")?;
    let identity = raw.connection.stable_id();
    let mut application = ApplicationProbe::new(take_application_bounded(harness).await?);
    if !cancelled {
        within_wire(
            tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
            "buffered downlink write",
            application.downlink.write(Bytes::from_static(PAYLOAD)),
        )
        .await?
        .map_err(|error| format!("buffered downlink write: {error:?}"))?;
    }
    let started = tokio::time::Instant::now();
    let deadline = started + REQUEST_RETIRE_BUDGET;
    if cancelled {
        drain_retiring_request(raw, observer, deadline, true, &[])?;
        // No explicit logical Close: the actual sink-loss monitor must expire
        // this test's 25ms recovery lease and wake its blocked application.
        application.retire(deadline, &[]).await?;
        if application.actor.termination()
            != Some(crate::ReliableDownlinkServerTermination::RecoveryExpired)
        {
            return Err("peer cancellation did not naturally expire recovery".to_owned());
        }
    } else {
        application.close(deadline, &[]).await?;
        drain_retiring_request(raw, observer, deadline, false, PAYLOAD)?;
    }
    if harness.server.session_count() != 0 {
        return Err("retired application retained a registry lease".to_owned());
    }
    println!(
        "R21_B_RETIRE|cancelled={cancelled}|elapsed_us={}|request_application_lease=zero",
        started.elapsed().as_micros()
    );
    independent_request_on_parent(harness, pool, identity).await
}

#[tokio::test(flavor = "current_thread")]
async fn logical_close_retires_request_and_drains_data_on_live_quic() {
    let harness = Harness::start();
    let pool = harness.pool();
    let outcome = exercise_retirement(&harness, &pool, false).await;
    let terminal = close_fixture(harness, pool);
    assert!(outcome.is_ok(), "{outcome:?}; terminal={terminal:?}");
    assert!(terminal.is_ok(), "{terminal:?}");
}

#[tokio::test(flavor = "current_thread")]
async fn peer_stop_retires_idle_request_without_closing_quic() {
    let harness = start_recovery_harness();
    let pool = harness.pool();
    let outcome = exercise_retirement(&harness, &pool, true).await;
    let terminal = close_fixture(harness, pool);
    assert!(outcome.is_ok(), "{outcome:?}; terminal={terminal:?}");
    assert!(terminal.is_ok(), "{terminal:?}");
}

fn read_old_payload(
    mut raw: RawDownlink,
    mut trace: ReliableTrace,
    expected: &'static [u8],
) -> Result<(RawDownlink, ReliableTrace), String> {
    blocking(move || {
        drive_block_on(&raw.island, &raw.drive, async {
            trace.read_live_payload(&mut raw.stream, expected).await
        })?;
        Ok((raw, trace))
    })
}

fn reject_consumed_attempt(
    harness: &Harness,
    pool: &H3SharedPool,
    identity: usize,
    attempt: Option<&'static str>,
) -> Result<(), String> {
    let mut request = harness.reliable_get("failed-candidate-live-parent");
    insert(&mut request, RELIABLE, "1");
    insert(&mut request, ACK, "3");
    if let Some(attempt) = attempt {
        // A resume attempt requires the exact fencing/1 marker; omitting it
        // is a malformed header combination (400), before actor admission.
        insert(&mut request, FENCING, "1");
        insert(&mut request, ATTEMPT, attempt);
    }
    let (raw, headers) = open_raw_request(pool, request, Bytes::new(), StatusCode::CONFLICT)
        .map_err(|error| format!("consumed attempt {attempt:?} at ACK 3: {error}"))?;
    let echo = headers.get(ATTEMPT).and_then(|value| value.to_str().ok());
    let fencing = headers.get(FENCING).and_then(|value| value.to_str().ok());
    if echo != attempt || fencing != attempt.map(|_| "1") {
        return Err(format!("consumed attempt 409 lost exact echo: {headers:?}"));
    }
    blocking(move || {
        let RawDownlink {
            island,
            drive,
            connection,
            mut stream,
        } = raw;
        drive_block_on(&island, &drive, async {
            let bytes = within_wire(
                tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
                "consumed attempt 409 drain",
                weneed_h3_transport::client::recv_full_body(&mut stream),
            )
            .await?
            .map_err(|error| format!("consumed attempt 409 drain: {error:?}"))?;
            if !bytes.is_empty()
                || connection.stable_id() != identity
                || connection.close_reason().is_some()
            {
                return Err("consumed attempt rejection affected its live QUIC parent".to_owned());
            }
            Ok(())
        })
    })
}

async fn exercise_failed_candidate(harness: &Harness, pool: &H3SharedPool) -> Result<(), String> {
    let mut request = harness.reliable_get("failed-candidate-live-parent");
    insert(&mut request, RELIABLE, "1");
    insert(&mut request, FENCING, "1");
    let (raw, _) = open_raw_request(pool, request, Bytes::new(), StatusCode::OK)?;
    let identity = raw.connection.stable_id();
    let mut application = ApplicationProbe::new(take_application_bounded(harness).await?);
    within_wire(
        tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
        "old generation initial write",
        application.downlink.write(Bytes::from_static(b"abcdef")),
    )
    .await?
    .map_err(|error| format!("old generation initial write: {error:?}"))?;
    let (raw, trace) = read_old_payload(raw, ReliableTrace::new(), b"abcdef")?;
    let (acknowledged, failed) = within_wire(
        tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
        "prepared candidate write failure",
        application.actor.fail_h1_candidate_for_test(3, 7),
    )
    .await?
    .map_err(|error| format!("prepared candidate injection: {error:?}"))?;
    if acknowledged != 3
        || !matches!(
            failed,
            crate::RealityH2ReliableDownlinkServerError::SinkUnavailable
        )
        || application.actor.termination().is_some()
    {
        return Err(format!(
            "candidate failure lost prepare state: ack={acknowledged}, error={failed:?}"
        ));
    }
    // The failed prepare has consumed attempt 7 and promoted required. These
    // are real H3 409s on the old connection, before the old sink is lost.
    reject_consumed_attempt(harness, pool, identity, None)?;
    reject_consumed_attempt(harness, pool, identity, Some("7"))?;
    let ack = within_wire(
        tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
        "failed prepare retained ACK",
        application.actor.acknowledge_applied(0),
    )
    .await?
    .map_err(|error| format!("failed prepare retained ACK: {error:?}"))?;
    if ack != 3 {
        return Err(format!("failed prepare rolled back ACK 3 to {ack}"));
    }
    within_wire(
        tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
        "old generation remains writable",
        application.downlink.write(Bytes::from_static(b"ghi")),
    )
    .await?
    .map_err(|error| format!("old generation remains writable: {error:?}"))?;
    let (raw, _) = read_old_payload(raw, trace, b"abcdefghi")?;
    let observer = harness.server.observer();
    within_wire(
        tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
        "failed candidate rejection requests retired",
        observer.wait_completed_requests(2),
    )
    .await?;
    if observer.snapshot().completed_requests != 2 || harness.server.session_count() != 1 {
        return Err("failed candidate retired the old request or its application early".to_owned());
    }
    let started = tokio::time::Instant::now();
    let deadline = started + REQUEST_RETIRE_BUDGET;
    // No further payload/Close after STOP: the higher candidate event must not
    // hide the old H3 pump's later loss or keep the application reader blocked.
    drain_retiring_request(raw, observer, deadline, true, &[]).map_err(|error| {
        format!(
            "{error}; actor={:?}; application_reader_finished={}; registered_sessions={}",
            application.actor.termination(),
            application.reader_finished(),
            harness.server.session_count(),
        )
    })?;
    application.retire(deadline, &[]).await?;
    if application.actor.termination()
        != Some(crate::ReliableDownlinkServerTermination::RecoveryExpired)
        || harness.server.session_count() != 0
    {
        return Err("failed candidate masked the old sink's natural recovery expiry".to_owned());
    }
    println!(
        "R21_B_FAILED_CANDIDATE|elapsed_us={}|request_application_lease=zero",
        started.elapsed().as_micros()
    );
    independent_request_on_parent(harness, pool, identity).await
}

#[tokio::test(flavor = "current_thread")]
async fn failed_candidate_then_old_sink_loss_retires_application_on_live_quic() {
    let harness = start_recovery_harness();
    let pool = harness.pool();
    let outcome = exercise_failed_candidate(&harness, &pool).await;
    let terminal = close_fixture(harness, pool);
    assert!(outcome.is_ok(), "{outcome:?}; terminal={terminal:?}");
    assert!(terminal.is_ok(), "{terminal:?}");
}

async fn prepare_shutdown_race(
    harness: &Harness,
    pool: &H3SharedPool,
) -> Result<(RawDownlink, ApplicationProbe), String> {
    // First retire one full session and prove successful reuse. Admission is
    // intentionally closed once endpoint shutdown starts, so reuse belongs
    // before that trigger rather than being asserted after GOAWAY.
    exercise_retirement(harness, pool, false).await?;
    let identity = pool
        .lock_pool()
        .as_ref()
        .and_then(H3PacketParentPool::current_stable_id)
        .ok_or("shutdown race lost the reused parent")?;
    let raw = admission::open_initial_downlink(harness, pool, "shutdown-race-live-parent")?;
    if raw.connection.stable_id() != identity {
        return Err("shutdown race opened a second parent".to_owned());
    }
    let application = ApplicationProbe::new(take_application_bounded(harness).await?);
    Ok((raw, application))
}

#[tokio::test(flavor = "current_thread")]
async fn endpoint_shutdown_races_request_and_application_retirement_after_same_quic_reuse() {
    let harness = Harness::start();
    let pool = harness.pool();
    let (raw, mut application) = match prepare_shutdown_race(&harness, &pool).await {
        Ok(prepared) => prepared,
        Err(error) => {
            let terminal = close_fixture(harness, pool);
            panic!("shutdown race preparation: {error}; terminal={terminal:?}");
        }
    };
    let observer = harness.server.observer();
    let accepted = observer.snapshot().accepted_requests;
    let gate = Arc::new(std::sync::Barrier::new(2));
    let server_gate = Arc::clone(&gate);
    let server = std::thread::spawn(move || {
        server_gate.wait();
        harness.server.shutdown()
    });
    let outcome = blocking(move || {
        let RawDownlink {
            island,
            drive,
            connection,
            mut stream,
        } = raw;
        drive_block_on(&island, &drive, async {
            if connection.close_reason().is_some() {
                // Always release the endpoint owner even on precondition failure.
                gate.wait();
                return Err("shutdown race parent closed before the trigger".to_owned());
            }
            let started = tokio::time::Instant::now();
            let deadline = started + REQUEST_RETIRE_BUDGET;
            gate.wait();
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            application.close(deadline, &[]).await?;
            within_wire(
                deadline,
                "shutdown racing request retirement",
                observer.wait_completed_requests(accepted),
            )
            .await?;
            if observer.snapshot().transport.requests != 0 {
                return Err("shutdown race retained a request lease".to_owned());
            }
            println!(
                "R21_B_SHUTDOWN_RACE|elapsed_us={}|request_application_lease=zero",
                started.elapsed().as_micros()
            );
            Ok(())
        })
    });
    // Close both owned endpoints and join the shutdown contender even when the
    // two-second application/request assertion failed. No forced success.
    let client_terminal = blocking(move || {
        pool.take()
            .ok_or("shutdown race client pool disappeared".to_owned())?
            .shutdown()
            .map(|report| report.snapshot())
            .map_err(|error| format!("shutdown race client terminal: {error:?}"))
    });
    let server_terminal = server
        .join()
        .map_err(|_| "shutdown race server owner panicked".to_owned())
        .and_then(|result| {
            result
                .map(|report| (report.transport(), report.live_sessions()))
                .map_err(|error| format!("shutdown race server terminal: {error:?}"))
        });
    assert!(outcome.is_ok(), "{outcome:?}; server={server_terminal:?}");
    assert_eq!(client_terminal, Ok(Snapshot::ZERO));
    assert_eq!(server_terminal, Ok((Snapshot::ZERO, 0)));
}
