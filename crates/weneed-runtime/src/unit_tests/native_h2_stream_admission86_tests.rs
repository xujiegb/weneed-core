// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Native Reality/H2 original250 stream admission, one finite sequence.
use super::*;
use crate::xhttp_h2_connection::stream_admission86::{Gate, Snapshot};
use crate::xhttp_h2_parent::asynchronous::{
    AsyncH2Body, NativeH2ParentPool, NativeH2ParentRegistry, NativeH2PendingResponse,
    NativeH2RegistryReport,
};
use crate::xhttp_h2_parent::{
    H2LongGetAdmissionFact, H2RequestCancellation, H2RequestJoinOutcome, H2RequestJoinReceipt,
    H2StreamingOpenError,
};
use http::{Method, Request};
use weneed_transport_core::PacketParent;
const HEADER: Duration = Duration::from_secs(8);

struct Held {
    body: AsyncH2Body,
    receipt: H2RequestJoinReceipt,
    stream: u32,
    parent_identity: usize,
}
struct Facts {
    cancel: H2LongGetAdmissionFact,
    released: H2LongGetAdmissionFact,
    deadline: H2LongGetAdmissionFact,
    cancel_invoked: Instant,
    release_invoked: Instant,
    old_receipts_joined: u64,
    after_deadline_stream: u32,
    after_deadline_parent: usize,
}

impl std::fmt::Debug for Facts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Facts")
            .field("cancel", &self.cancel)
            .field("released", &self.released)
            .field("deadline", &self.deadline)
            .field("cancel_invoked", &self.cancel_invoked)
            .field("release_invoked", &self.release_invoked)
            .field("old_receipts_joined", &self.old_receipts_joined)
            .field("after_deadline_stream", &self.after_deadline_stream)
            .field("after_deadline_parent", &self.after_deadline_parent)
            .finish()
    }
}
fn failure(value: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}
async fn stage(
    pool: &NativeH2ParentPool,
    gate: &Gate,
    label: &str,
    token: CancellationToken,
    deadline: Instant,
) -> io::Result<NativeH2PendingResponse> {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(format!("https://www.microsoft.com{}{label}", gate.path()));
    if label == "reserved-control" {
        request = request.header(
            weneed_transport_core::downlink::RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
            "1",
        );
    }
    pool.stage_streaming_request(
        PacketParent::Existing,
        request.body(()).unwrap(),
        HEADER,
        H2RequestCancellation::single(token),
        Some(deadline),
    )
    .await
    .map_err(failure)
}
async fn opened(pending: NativeH2PendingResponse, status: u16) -> io::Result<Held> {
    let receipt = pending.request_receipt();
    let mut response = pending.wait().await.map_err(failure)?;
    require(
        response.status == status,
        "unexpected actual admission response status",
    )?;
    let headers = receipt.wait_test_response_headers().await?;
    require(
        headers.len() == 1
            && headers[0].status == status
            && headers[0].response_path == "streaming_request",
        "original header source identity missing",
    )?;
    response.body.finish_establishment();
    Ok(Held {
        body: response.body,
        receipt,
        stream: headers[0].stream_id,
        parent_identity: headers[0].parent_identity,
    })
}
async fn end(mut held: Held) -> io::Result<()> {
    require(
        held.body.read(&mut [0; 1]).await? == 0,
        "admission fixture acquired application payload",
    )?;
    require(
        held.receipt.wait_joined().await == H2RequestJoinOutcome::Joined,
        "original response owner did not join",
    )?;
    require(
        held.receipt.test_failures().is_empty() && !held.receipt.test_failures_overflow(),
        "legal existing stream failed or observation overflowed",
    )
}
async fn pending(
    receipt: &H2RequestJoinReceipt,
    registry: &NativeH2ParentRegistry,
    gate: &Gate,
    deadline: Instant,
) -> io::Result<H2LongGetAdmissionFact> {
    let fact = receipt.test_wait_long_get_pending(deadline).await?;
    require(
        fact.active == 249
            && fact.peer_max == Some(250)
            && !fact.closed
            && fact.stream_id.is_none()
            && fact.result.is_none()
            && !fact.dropped,
        "original longGET acquire did not actually wait at peer250 minus reserved1",
    )?;
    let wire = gate.snapshot();
    require(
        !wire.invalid && wire.connections == 1 && wire.held == 249,
        "pressure did not remain one physical parent with249 original response owners",
    )?;
    require(
        registry.snapshot().h2_connections == 1,
        "multiple TCP parents substituted for stream admission",
    )?;
    Ok(fact)
}
fn completed_fact(
    receipt: &H2RequestJoinReceipt,
    expected: Result<(), H2StreamingOpenError>,
) -> io::Result<H2LongGetAdmissionFact> {
    let facts = receipt.test_long_get_admission();
    require(
        facts.len() == 1 && !receipt.test_failures_overflow(),
        "one bounded original longGET wait required",
    )?;
    let fact = facts.into_iter().next().unwrap();
    require(
        fact.result == Some(expected) && fact.finished.is_some() && !fact.dropped,
        "original acquire result was replaced by drop or wrong classification",
    )?;
    Ok(fact)
}

async fn exercise(
    pool: &NativeH2ParentPool,
    registry: &NativeH2ParentRegistry,
    gate: &Gate,
    deadline: Instant,
) -> io::Result<Facts> {
    let mut held = open_siblings_and_reserved_control(pool, registry, gate, deadline).await?;

    let token = CancellationToken::new();
    let cancelled = stage(pool, gate, "cancelled", token.clone(), deadline).await?;
    let cancel_receipt = cancelled.request_receipt();
    pending(&cancel_receipt, registry, gate, deadline).await?;
    let cancel_invoked = Instant::now();
    token.cancel();
    let cancel =
        observe_cancelled_admission(cancelled, &cancel_receipt, registry, gate, cancel_invoked)
            .await?;

    let released = stage(
        pool,
        gate,
        "replacement",
        CancellationToken::new(),
        deadline,
    )
    .await?;
    let release_receipt = released.request_receipt();
    pending(&release_receipt, registry, gate, deadline).await?;
    let release_invoked = Instant::now();
    gate.release_one()?;
    let first = held.remove(0);
    end(first).await?;
    let replacement = opened(released, 200).await?;
    let released = completed_fact(&release_receipt, Ok(()))?;
    require(
        released.finished.unwrap() >= release_invoked
            && !held.iter().any(|old| old.stream == replacement.stream),
        "released original EOF did not wake same acquisition",
    )?;
    held.push(replacement);
    require(
        gate.snapshot().held == 249 && registry.snapshot().streams_opened == 251,
        "original population did not return to249 held streams",
    )?;

    let expired = stage(pool, gate, "deadline", CancellationToken::new(), deadline).await?;
    let deadline_receipt = expired.request_receipt();
    pending(&deadline_receipt, registry, gate, deadline).await?;
    require(
        matches!(expired.wait().await, Err(H2StreamingOpenError::TimedOut)),
        "original longGET header deadline did not expire",
    )?;
    require(
        deadline_receipt.wait_joined().await == H2RequestJoinOutcome::Joined,
        "expired original request did not naturally join",
    )?;
    let deadline_fact = completed_fact(&deadline_receipt, Err(H2StreamingOpenError::TimedOut))?;
    require(
        deadline_fact.finished.unwrap() >= deadline_fact.deadline
            && gate.snapshot().requests.len() == 251
            && registry.snapshot().streams_opened == 251,
        "expired longGET acquired a stream or rewrote its original deadline",
    )?;
    // Original timeout retires future admission, while already established
    // response owners still get their real EOF. Do not cancel them to hurry it.
    gate.release_all()?;
    for response in held {
        end(response).await?;
    }
    while registry.snapshot().parent_tasks_finished == 0 {
        tokio::time::sleep(fixture::POLL).await;
    }
    let old_receipts_joined = registry.snapshot().request_tasks_joined;
    let after = opened(
        stage(
            pool,
            gate,
            "after-deadline",
            CancellationToken::new(),
            deadline,
        )
        .await?,
        200,
    )
    .await?;
    let after_deadline_stream = after.stream;
    let after_deadline_parent = after.parent_identity;
    end(after).await?;
    require(
        cancel_receipt.test_failures().is_empty() && deadline_receipt.test_failures().is_empty(),
        "local admission cancellation/deadline invented an h2 codec error",
    )?;
    Ok(Facts {
        cancel,
        released,
        deadline: deadline_fact,
        cancel_invoked,
        release_invoked,
        old_receipts_joined,
        after_deadline_stream,
        after_deadline_parent,
    })
}
fn verify(
    facts: &Facts,
    peer: &Snapshot,
    report: &NativeH2RegistryReport,
    server: &fixture::FixtureReport,
) -> io::Result<()> {
    require(
        !peer.invalid
            && peer.connections == 2
            && peer.returning == 2
            && peer.held == 0
            && peer.peak_held == 249
            && peer.releases == 250
            && peer.dropped_unreleased == 0,
        "original held peer response owners did not release cleanly",
    )?;
    require(
        peer.requests.len() == 252
            && peer.requests.iter().filter(|r| r.connection == 1).count() == 251
            && peer.requests.iter().filter(|r| r.connection == 2).count() == 1
            && !peer
                .requests
                .iter()
                .any(|r| r.label == "cancelled" || r.label == "deadline"),
        "wrong actual wire admission population",
    )?;
    require(
        peer.requests
            .iter()
            .find(|r| r.label == "after-deadline")
            .is_some_and(|r| r.connection == 2 && r.stream == facts.after_deadline_stream),
        "deadline did not retire only future parent admission",
    )?;
    require(
        facts.cancel.parent_identity == facts.released.parent_identity
            && facts.cancel.parent_identity == facts.deadline.parent_identity
            && facts.cancel.receipt_identity != facts.released.receipt_identity
            && facts.cancel.receipt_identity != facts.deadline.receipt_identity,
        "three admission cases lost their original held parent/receipt identities",
    )?;
    require(
        facts.old_receipts_joined == 253
            && facts.after_deadline_parent != facts.cancel.parent_identity,
        "retired request owner totals or new parent header identity mismatch",
    )?;
    require(
        report.is_quiescent()
            && report.parent_panics == 0
            && report.request_panics == 0
            && report.connection_errors == 0
            && report.request_tasks_started == 254
            && report.request_slots_started == 254
            && report.streams_opened == 252
            && report.h2_connections == 2
            && report.reality_authenticated_connections == 2,
        "original Native task/slot/physical join population mismatch",
    )?;
    require(
        report.request_tasks_cancelled_joined == 0,
        "routine local acquire results were replaced with task abortion",
    )?;
    let h = server.server.h2();
    require(
        server.targets == 0
            && server.observations == 2
            && h.parents_failed() == 0
            && h.accepted_requests() == 252
            && h.completed_requests() == 252
            && h.requests_aborted() == 0
            && h.request_panics() == 0
            && h.drain_timeouts() == 0
            && h.applications_dispatched() == 0,
        "original authenticated server ownership/accounting mismatch",
    )?;
    require(
        server.server.server().is_some_and(|s| {
            s.handshake_failures() == 0
                && s.authenticated_failed() == 0
                && s.fallback_started() == 0
                && s.worker_panics() == 0
        }),
        "original Reality handshake/worker failure",
    )
}
#[test]
fn native_real_original250_long_get_admission_control_cancel_eof_release_and_deadline()
-> io::Result<()> {
    let gate = Gate::register()?;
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
        if outcome.is_err() {
            let _ = gate.release_all();
        }
        drop(pool);
        stop.cancel();
        let report = registry.shutdown().await;
        (outcome, report)
    });
    let driver_report = driver.shutdown();
    let server = fixture.finish();
    let peer = gate.snapshot();
    eprintln!(
        "C55_NATIVE_STREAM86|client={outcome:?}|registry={report:?}|peer={peer:?}|driver={driver_report:?}|server={server:?}|settings250_original=true|longGET249_same_physical=true|Core=false|no_NEW_runtime=true"
    );
    let facts = outcome?;
    let server = server?;
    require(
        driver_clean(&driver_report.map_err(failure)?),
        "original driver did not join",
    )?;
    verify(&facts, &peer, &report, &server)
}

async fn open_siblings_and_reserved_control(
    pool: &NativeH2ParentPool,
    registry: &NativeH2ParentRegistry,
    gate: &Gate,
    deadline: Instant,
) -> io::Result<Vec<Held>> {
    let mut held = Vec::with_capacity(249);
    for index in 0..249 {
        let response = opened(
            stage(
                pool,
                gate,
                &format!("held-{index}"),
                CancellationToken::new(),
                deadline,
            )
            .await?,
            200,
        )
        .await?;
        require(
            !held.iter().any(|old: &Held| old.stream == response.stream),
            "duplicate real H2 stream id",
        )?;
        held.push(response);
    }
    require(
        gate.snapshot().held == 249 && registry.snapshot().streams_opened == 249,
        "original250-minus1 held population mismatch",
    )?;
    // Canonical finite ACK-only GET is excluded by the original longGET gate.
    // Its success is stream-reservation evidence, not a reliable-session ACK.
    let short = opened(
        stage(
            pool,
            gate,
            "reserved-control",
            CancellationToken::new(),
            deadline,
        )
        .await?,
        204,
    )
    .await?;
    require(
        !held.iter().any(|old| old.stream == short.stream),
        "reserved control reused a held stream",
    )?;
    end(short).await?;
    require(
        gate.snapshot().held == 249 && registry.snapshot().streams_opened == 250,
        "finite original control could not use reserved stream",
    )?;

    Ok(held)
}

async fn observe_cancelled_admission(
    cancelled: crate::xhttp_h2_parent::asynchronous::NativeH2PendingResponse,
    cancel_receipt: &H2RequestJoinReceipt,
    registry: &NativeH2ParentRegistry,
    gate: &Gate,
    cancel_invoked: Instant,
) -> io::Result<H2LongGetAdmissionFact> {
    require(
        matches!(cancelled.wait().await, Err(H2StreamingOpenError::Cancelled)),
        "original caller cancellation classification changed",
    )?;
    require(
        cancel_receipt.wait_joined().await == H2RequestJoinOutcome::Joined,
        "cancelled admission request did not naturally join",
    )?;
    let cancel = completed_fact(cancel_receipt, Err(H2StreamingOpenError::Cancelled))?;
    require(
        cancel.finished.unwrap() >= cancel_invoked
            && gate.snapshot().requests.len() == 250
            && registry.snapshot().streams_opened == 250,
        "cancelled longGET acquired a stream/peer handoff",
    )?;

    Ok(cancel)
}
