// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Six finite Native parent controls through original real Reality/H2 fixtures.
use super::*;
use crate::xhttp_h2_connection::protocol80::{Gate, JobFact, Kind, RequestFact, Snapshot};
use crate::xhttp_h2_parent::asynchronous::{
    AsyncH2Body, NativeH2ParentPool, NativeH2ParentRegistry, NativeH2RegistryReport,
};
use crate::xhttp_h2_parent::{
    H2RequestCancellation, H2RequestJoinOutcome, H2ResponseFailureFact, H2ResponseTrailerFact,
    H2StreamingOpenError, TestResponseHeaders,
};
use http::{Method, Request};
use weneed_transport_core::PacketParent;

const HEADER: Duration = Duration::from_secs(8);
fn failure(value: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}
fn request(gate: &Gate, subject: bool) -> Request<()> {
    let method = if subject
        && matches!(
            gate.kind(),
            Kind::BadHeaders | Kind::GoodTrailers | Kind::BadTrailers
        ) {
        Method::POST
    } else {
        Method::GET
    };
    Request::builder()
        .method(method)
        .uri(format!(
            "https://www.microsoft.com{}{}",
            gate.path(),
            if subject { "subject" } else { "sibling" }
        ))
        .body(())
        .unwrap()
}
async fn exact(body: &mut AsyncH2Body, expected: &[u8]) -> io::Result<()> {
    let mut bytes = vec![0; expected.len()];
    let mut offset = 0;
    while offset < bytes.len() {
        let n = body.read(&mut bytes[offset..]).await?;
        require(n != 0, "protocol80 premature prefix EOF")?;
        offset += n;
    }
    require(
        bytes == expected,
        "protocol80 original response bytes changed",
    )
}
async fn eof(body: &mut AsyncH2Body) -> io::Result<()> {
    require(
        body.read(&mut [0; 1]).await? == 0,
        "protocol80 unexpected extra body",
    )
}
fn library_protocol(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<h2::Error>())
        .is_some_and(|error| {
            error.reason() == Some(h2::Reason::PROTOCOL_ERROR)
                && error.is_library()
                && error.is_reset()
                && !error.is_remote()
                && !error.is_io()
                && !error.is_go_away()
        })
}
struct Facts {
    started: Instant,
    returned: Instant,
    open_error: Option<H2StreamingOpenError>,
    status: Option<u16>,
    headers: Vec<TestResponseHeaders>,
    failures: Vec<H2ResponseFailureFact>,
    trailers: Vec<H2ResponseTrailerFact>,
    consumer_error: Option<String>,
    subject_join: H2RequestJoinOutcome,
    sibling_join: H2RequestJoinOutcome,
}
impl std::fmt::Debug for Facts {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Facts")
            .field("started", &self.started)
            .field("returned", &self.returned)
            .field("open_error", &self.open_error)
            .field("status", &self.status)
            .field("headers", &self.headers)
            .field("failures", &self.failures)
            .field("trailers", &self.trailers)
            .field("consumer_error", &self.consumer_error)
            .field("subject_join", &self.subject_join)
            .field("sibling_join", &self.sibling_join)
            .finish()
    }
}

async fn exercise(
    pool: &NativeH2ParentPool,
    registry: &NativeH2ParentRegistry,
    gate: &Gate,
    deadline: Instant,
) -> io::Result<Facts> {
    let kind = gate.kind();
    let token = CancellationToken::new();
    let cancellation = H2RequestCancellation::single(token);
    let started = Instant::now();
    let req = request(gate, true);
    let (mut upload, pending) = if req.method() == Method::POST {
        let (upload, pending) = pool
            .open_streaming_upload_request(
                PacketParent::Existing,
                req,
                HEADER,
                cancellation,
                Some(deadline),
            )
            .await
            .map_err(failure)?;
        (Some(upload), pending)
    } else {
        (
            None,
            pool.stage_streaming_request(
                PacketParent::Existing,
                req,
                HEADER,
                cancellation,
                Some(deadline),
            )
            .await
            .map_err(failure)?,
        )
    };
    let receipt = pending.request_receipt();
    if matches!(kind, Kind::GoodTrailers | Kind::BadTrailers) {
        receipt.test_enable_trailer_observation(gate)?;
    }
    // BadTrailer deliberately keeps the original request direction open so
    // the peer's original SendStream.poll_reset can ACCEPT the ensuing RST.
    // GoodTrailer uses the ordinary actual upload End marker.
    if kind == Kind::GoodTrailers {
        upload
            .as_mut()
            .unwrap()
            .close_write_with_deadline(Some(deadline))
            .await?;
    }
    let response = pending.wait().await;
    let returned = Instant::now();
    let ObservedResponse {
        open_error,
        status,
        headers,
        consumer_error,
    } = observe_subject_response(kind, gate, &receipt, response).await?;
    if let Some(upload) = upload.take() {
        if kind != Kind::GoodTrailers {
            upload.abort();
        }
        drop(upload);
    }
    let subject_join = receipt.wait_joined().await;
    let failures = receipt.test_failures();
    let trailers = receipt.test_trailers();
    assert_subject_receipt(&receipt, subject_join)?;
    if kind == Kind::HeaderDeadline {
        // The request receipt precedes handling of its parent-retire result.
        // Wait for the actual original parent finish under the same outer IO
        // deadline before testing admission on a healthy replacement.
        while registry.snapshot().parent_tasks_finished == 0 {
            tokio::time::sleep(fixture::POLL).await;
        }
    }
    let sibling = pool
        .stage_streaming_request(
            PacketParent::Existing,
            request(gate, false),
            HEADER,
            H2RequestCancellation::single(CancellationToken::new()),
            Some(deadline),
        )
        .await
        .map_err(failure)?;
    let sibling_receipt = sibling.request_receipt();
    let sibling_join = complete_protocol_sibling(sibling, &sibling_receipt).await?;
    Ok(Facts {
        started,
        returned,
        open_error,
        status,
        headers,
        failures,
        trailers,
        consumer_error,
        subject_join,
        sibling_join,
    })
}

fn verify_response_identity(facts: &Facts, subject: &RequestFact, job: &JobFact) -> io::Result<()> {
    if let Some(status) = facts.status {
        require(
            facts.headers.len() == 1
                && facts.headers[0].status == status
                && facts.headers[0].stream_id == subject.stream
                && facts.headers[0].response_path
                    == if subject.method == "POST" {
                        "streaming_upload"
                    } else {
                        "streaming_request"
                    },
            "original header producer identity/status does not match subject",
        )?;
    }
    require(
        job.upload_bytes == 0,
        "protocol fixture invented upload application data",
    )?;
    if let Some(error) = &job.upload_error {
        require(
            error.reason == Some(1)
                && error.remote == Some(true)
                && error.library == Some(false)
                && error.io == Some(false),
            "peer upload error was not the original same-stream client codec reset",
        )?;
    }
    Ok(())
}

fn verify_codec_sources(
    kind: Kind,
    facts: &Facts,
    subject: &RequestFact,
    job: &JobFact,
    report: &NativeH2RegistryReport,
) -> io::Result<()> {
    let negative = matches!(
        kind,
        Kind::BadHeaders | Kind::BadBodyLength | Kind::BadTrailers
    );
    if negative {
        let phase = if kind == Kind::BadHeaders {
            "headers"
        } else {
            "body"
        };
        require(
            facts
                .failures
                .iter()
                .any(|f| f.phase == phase || (kind == Kind::BadTrailers && f.phase == "trailers")),
            "required original codec producer source absent",
        )?;
        if kind != Kind::BadHeaders {
            require(
                facts.failures.iter().any(|f| f.phase == "consumer"),
                "actual consumer error source absent",
            )?;
        }
        for f in &facts.failures {
            require(
                f.stream_id == subject.stream
                    && f.reason_code == Some(1)
                    && f.library()
                    && f.reset()
                    && !f.remote()
                    && !f.io()
                    && !f.goaway(),
                "receipt source is not original local h2 protocol reset on subject",
            )?;
            require(
                f.response_path
                    == if subject.method == "POST" {
                        "streaming_upload"
                    } else {
                        "streaming_request"
                    },
                "response path ownership changed",
            )?;
            require(
                f.parent_identity == facts.failures[0].parent_identity
                    && f.receipt_identity == facts.failures[0].receipt_identity
                    && f.parent_serial == facts.failures[0].parent_serial
                    && f.receipt_serial == facts.failures[0].receipt_serial,
                "failure sources did not retain one actual receipt/parent",
            )?;
        }
        let rst =
            report.control_frames.io_accepted.last_rst.ok_or_else(|| {
                failure("local protocol reset had no actual IO-accepted frame fact")
            })?;
        require(
            rst.stream_id == subject.stream
                && rst.error_code == 1
                && rst.owner_id == facts.failures[0].control_owner_id,
            "IO-accepted reset does not match codec source",
        )?;
        require(
            job.reset
                .as_ref()
                .is_some_and(|reset| reset.reason == Some(1) && reset.original_error.is_none()),
            "original peer poll_reset did not separately accept the protocol RST",
        )?;
    } else {
        require(
            facts.failures.is_empty(),
            "valid status/trailers/deadline acquired a fabricated codec failure",
        )?;
    }
    Ok(())
}

fn verify_protocol_completion(
    kind: Kind,
    facts: &Facts,
    subject: &RequestFact,
    peer: &Snapshot,
) -> io::Result<()> {
    if matches!(kind, Kind::BadHeaders | Kind::BadTrailers) {
        require(
            peer.mutations.len() == 1 && peer.mutations[0].stream == subject.stream,
            "guarded original IO mutation missing/duplicated",
        )?;
        let mutation = &peer.mutations[0];
        let (expected_header, earliest) = if kind == Kind::BadHeaders {
            (1, facts.started)
        } else {
            (2, facts.returned)
        };
        require(
            mutation.before == 0x90
                && mutation.after == 0x88
                && mutation.header_ordinal == expected_header,
            "accepted wire mutation did not match the registered HPACK fault",
        )?;
        // Both clocks belong to this test process. Trailer release happens
        // only after the original response has returned and its prefix is read.
        require(
            mutation.at >= earliest,
            "accepted wire mutation preceded its original request/response phase",
        )?;
    } else {
        require(peer.mutations.is_empty(), "unexpected wire modification")?;
    }
    match kind {
        Kind::GoodTrailers => require(
            facts.trailers.len() == 1
                && facts.trailers[0].present
                && facts.trailers[0].fields == 1
                && facts.trailers[0].c55_proof
                && facts.trailers[0].stream_id == subject.stream,
            "legal trailers were never actually consumed by original API",
        )?,
        Kind::Status503 => require(
            facts.status == Some(503) && facts.open_error.is_none() && facts.trailers.is_empty(),
            "HTTP status is not an h2 protocol error; original status/EOF changed",
        )?,
        Kind::HeaderDeadline => require(
            facts.open_error == Some(H2StreamingOpenError::TimedOut)
                && facts.returned >= facts.started + HEADER
                && facts.headers.is_empty()
                && facts.trailers.is_empty(),
            "original8s header deadline/retirement not observed",
        )?,
        _ => require(
            facts.trailers.is_empty(),
            "illegal protocol input acquired successful trailers evidence",
        )?,
    }
    Ok(())
}

fn verify(
    kind: Kind,
    facts: &Facts,
    peer: &Snapshot,
    report: &NativeH2RegistryReport,
    server: &fixture::FixtureReport,
) -> io::Result<()> {
    require(
        !peer.invalid && peer.requests.len() == 2 && peer.jobs.len() == 2,
        "bounded original peer request/job population invalid",
    )?;
    let subject = peer
        .requests
        .iter()
        .find(|r| r.subject)
        .ok_or_else(|| failure("peer never accepted subject"))?;
    let sibling = peer
        .requests
        .iter()
        .find(|r| !r.subject)
        .ok_or_else(|| failure("peer never accepted sibling"))?;
    let expected = if kind == Kind::HeaderDeadline { 2 } else { 1 };
    require(
        subject.connection == 1
            && sibling.connection == expected
            && peer.connections == expected
            && peer.returning == expected,
        "original healthy parent/sibling or deadline retirement population wrong",
    )?;
    if expected == 1 {
        require(
            subject.stream != sibling.stream,
            "sibling reused stream identity",
        )?;
    }
    require(
        report.is_quiescent()
            && report.parent_panics == 0
            && report.request_panics == 0
            && report.connection_errors == 0,
        "original Native registry request/connection owners failed",
    )?;
    require(
        report.h2_connections == expected
            && report.reality_authenticated_connections == expected
            && report.streams_opened == 2
            && report.request_tasks_started == 2
            && report.request_slots_started == 2
            && report.control_frames.io_instances_attached == expected
            && report.control_frames.io_instances_drop_started == expected,
        "actual authenticated peer/task/IO population changed",
    )?;
    require(
        report
            .control_frames
            .response_completion
            .preserved_complete_no_error
            == 0,
        "protocol control was replaced by completed-response NO_ERROR exception",
    )?;
    require(
        server.targets == 0
            && usize::try_from(expected) == Ok(server.observations)
            && server.server.server().is_some_and(|s| {
                s.handshake_failures() == 0
                    && s.authenticated_failed() == 0
                    && s.fallback_started() == 0
                    && s.worker_panics() == 0
            }),
        "real Reality peer/observation/owner failure",
    )?;
    let h = server.server.h2();
    require(
        h.parents_failed() == 0
            && h.accepted_requests() == 2
            && h.completed_requests() == 2
            && h.requests_aborted() == 0
            && h.request_panics() == 0
            && h.route_failures() == 0
            && h.drain_timeouts() == 0
            && h.applications_dispatched() == 0,
        "original H2 peer request/close accounting failed",
    )?;
    let job = peer.jobs.iter().find(|job| job.request.subject).unwrap();
    verify_response_identity(facts, subject, job)?;
    verify_codec_sources(kind, facts, subject, job, report)?;
    verify_protocol_completion(kind, facts, subject, peer)?;
    Ok(())
}

fn run(kind: Kind) -> io::Result<()> {
    let gate = Gate::register(kind)?;
    let fixture = Fixture::start_control_transport(gate.path())?;
    let (connector, address) = fixture.control_connector()?;
    let mut driver = Fixture::driver()?;
    let stop = CancellationToken::new();
    let (outcome, report) = driver.block_on(async {
        let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
        let pool =
            NativeH2ParentPool::new_lazy(connector, address, None, stop.clone(), registry.clone());
        let deadline = Instant::now() + IO;
        let outcome = tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            exercise(&pool, &registry, &gate, deadline),
        )
        .await
        .map_err(failure)
        .and_then(|r| r);
        drop(pool);
        stop.cancel();
        let report = registry.shutdown().await;
        (outcome, report)
    });
    let driver_report = driver.shutdown();
    let server = fixture.finish();
    let peer = gate.snapshot();
    eprintln!(
        "C55_REAL_PROTOCOL80|case={kind:?}|client={outcome:?}|Native={report:?}|peer={peer:?}|driver={driver_report:?}|server={server:?}|Core=false|new_runtime=false|original_window_settings=true"
    );
    let facts = outcome?;
    let server = server?;
    let driver_report = driver_report.map_err(failure)?;
    require(
        driver_clean(&driver_report),
        "original driver owner not clean",
    )?;
    verify(kind, &facts, &peer, &report, &server)
}
#[test]
fn native_real_h2_valid_503_preserves_status_and_healthy_sibling() -> io::Result<()> {
    run(Kind::Status503)
}
#[test]
fn native_real_h2_bad_response_headers_keep_original_codec_source() -> io::Result<()> {
    run(Kind::BadHeaders)
}
#[test]
fn native_real_h2_bad_body_length_keeps_original_codec_and_consumer_source() -> io::Result<()> {
    run(Kind::BadBodyLength)
}
#[test]
fn native_real_h2_legal_trailers_are_actually_consumed_before_eof() -> io::Result<()> {
    run(Kind::GoodTrailers)
}
#[test]
fn native_real_h2_illegal_trailer_pseudo_header_keeps_original_codec_source() -> io::Result<()> {
    run(Kind::BadTrailers)
}
#[test]
fn native_real_h2_original_eight_second_header_deadline_retires_parent() -> io::Result<()> {
    run(Kind::HeaderDeadline)
}

struct ObservedResponse {
    open_error: Option<H2StreamingOpenError>,
    status: Option<u16>,
    headers: Vec<TestResponseHeaders>,
    consumer_error: Option<String>,
}

async fn observe_subject_response(
    kind: Kind,
    gate: &Gate,
    receipt: &crate::xhttp_h2_parent::asynchronous::NativeH2RequestReceipt,
    response: Result<
        crate::xhttp_native_response::NativeHttpResponse<AsyncH2Body>,
        H2StreamingOpenError,
    >,
) -> io::Result<ObservedResponse> {
    let mut open_error = None;
    let mut status = None;
    let mut headers = Vec::new();
    let mut consumer_error = None;
    match response {
        Err(error) => {
            require(
                matches!(
                    (kind, error),
                    (Kind::BadHeaders, H2StreamingOpenError::Transport)
                        | (Kind::HeaderDeadline, H2StreamingOpenError::TimedOut)
                ),
                "wrong original header error classification",
            )?;
            open_error = Some(error);
        }
        Ok(mut response) => {
            require(
                !matches!(kind, Kind::BadHeaders | Kind::HeaderDeadline),
                "invalid/deadline response unexpectedly opened",
            )?;
            status = Some(response.status);
            headers = receipt.wait_test_response_headers().await?;
            response.body.finish_establishment();
            match kind {
                Kind::Status503 => {
                    require(response.status == 503, "valid HTTP status503 was rewritten")?;
                    eof(&mut response.body).await?;
                }
                Kind::GoodTrailers => {
                    require(response.status == 200, "trailer response status changed")?;
                    exact(&mut response.body, b"prefix").await?;
                    gate.release();
                    eof(&mut response.body).await?;
                }
                Kind::BadBodyLength | Kind::BadTrailers => {
                    require(
                        response.status == 200,
                        "hard body fault lost original successful HEADERS",
                    )?;
                    if kind == Kind::BadTrailers {
                        exact(&mut response.body, b"prefix").await?;
                    }
                    gate.release();
                    let error = response
                        .body
                        .read(&mut [0; 32])
                        .await
                        .err()
                        .ok_or_else(|| failure("codec accepted invalid DATA length/trailer"))?;
                    require(
                        library_protocol(&error),
                        "body consumer did not return ORIGINAL library PROTOCOL_ERROR reset",
                    )?;
                    consumer_error = Some(format!("{error:?}"));
                }
                _ => unreachable!(),
            }
        }
    }

    Ok(ObservedResponse {
        open_error,
        status,
        headers,
        consumer_error,
    })
}
fn assert_subject_receipt(
    receipt: &crate::xhttp_h2_parent::asynchronous::NativeH2RequestReceipt,
    subject_join: H2RequestJoinOutcome,
) -> io::Result<()> {
    require(
        !receipt.test_failures_overflow(),
        "original receipt source history overflow",
    )?;
    require(
        !receipt.test_trailer_preserved_complete(),
        "trailer-only fixture borrowed DATA-EOS completion proof",
    )?;
    require(
        subject_join == H2RequestJoinOutcome::Joined,
        "original subject request did not join",
    )?;
    Ok(())
}

async fn complete_protocol_sibling(
    sibling: crate::xhttp_h2_parent::asynchronous::NativeH2PendingResponse,
    sibling_receipt: &crate::xhttp_h2_parent::asynchronous::NativeH2RequestReceipt,
) -> io::Result<H2RequestJoinOutcome> {
    let mut sibling = sibling.wait().await.map_err(failure)?;
    require(sibling.status == 200, "legitimate sibling response failed")?;
    sibling.body.finish_establishment();
    exact(&mut sibling.body, b"sibling-ok").await?;
    eof(&mut sibling.body).await?;
    drop(sibling);
    let sibling_join = sibling_receipt.wait_joined().await;
    require(
        sibling_join == H2RequestJoinOutcome::Joined
            && sibling_receipt.test_failures().is_empty()
            && !sibling_receipt.test_failures_overflow(),
        "legitimate sibling error/owner contamination",
    )?;
    Ok(sibling_join)
}
