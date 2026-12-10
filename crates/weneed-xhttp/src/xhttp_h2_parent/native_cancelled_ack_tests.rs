// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Mechanism only: real Native request cancellation, remote RST evidence, and
//! the original finite-response send error. No routing/error classification changes.
use super::*;
use std::task::{Context, Poll, Waker};
use weneed_transport_core::downlink::{
    RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME, RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME,
    RELIABLE_DOWNLINK_ACK_HEADER_NAME, RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_VALUE,
};

const CONTROL_BOUND: Duration = Duration::from_secs(2);

#[derive(Debug)]
#[allow(
    dead_code,
    reason = "Retain every one-poll variant in failure diagnostics without draining the request"
)]
enum BodyObservation {
    Pending,
    Data(usize),
    Eof,
    Error {
        reason: Option<h2::Reason>,
        remote: bool,
        reset: bool,
        go_away: bool,
        io: bool,
        original: String,
    },
}

impl BodyObservation {
    fn remote_cancel(&self) -> bool {
        matches!(self, Self::Error {
            reason: Some(reason), remote: true, reset: true, go_away: false, io: false, ..
        } if *reason == h2::Reason::CANCEL)
    }
}

fn observe_body_once(request: &mut Request<h2::RecvStream>) -> BodyObservation {
    // Deliberately one poll: no draining loop and no receive-credit mutation.
    match request
        .body_mut()
        .poll_data(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Pending => BodyObservation::Pending,
        Poll::Ready(None) => BodyObservation::Eof,
        Poll::Ready(Some(Ok(bytes))) => BodyObservation::Data(bytes.len()),
        Poll::Ready(Some(Err(error))) => BodyObservation::Error {
            reason: error.reason(),
            remote: error.is_remote(),
            reset: error.is_reset(),
            go_away: error.is_go_away(),
            io: error.is_io(),
            original: format!("{error:?}"),
        },
    }
}

struct ResetObservation {
    before_pending: bool,
    before_send: h2::Reason,
    after_send_cancel: bool,
    after_send: String,
}
struct SendErrorObservation {
    reason: Option<h2::Reason>,
    remote: bool,
    reset: bool,
    io: bool,
}
struct SiblingObservation {
    stream: u32,
    body_eof: bool,
    reset_pending: bool,
    exact: bool,
    receipt: H2RequestJoinOutcome,
}

struct Facts {
    stream: u32,
    body_before: BodyObservation,
    body_after_cancel: BodyObservation,
    body_after_send_error: BodyObservation,
    reset: ResetObservation,
    original_send_error: String,
    send_error: SendErrorObservation,
    client_cancelled: bool,
    cancelled_receipt: H2RequestJoinOutcome,
    sibling: SiblingObservation,
    parent_healthy: bool,
}
impl std::fmt::Debug for Facts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Facts")
            .field("stream", &self.stream)
            .field("body_before", &self.body_before)
            .field("body_after_cancel", &self.body_after_cancel)
            .field("body_after_send_error", &self.body_after_send_error)
            .field("reset_before_pending", &self.reset.before_pending)
            .field("reset_before_send", &self.reset.before_send)
            .field("reset_after_send_cancel", &self.reset.after_send_cancel)
            .field("reset_after_send", &self.reset.after_send)
            .field("original_send_error", &self.original_send_error)
            .field("send_error_reason", &self.send_error.reason)
            .field("send_error_remote", &self.send_error.remote)
            .field("send_error_reset", &self.send_error.reset)
            .field("send_error_io", &self.send_error.io)
            .field("client_cancelled", &self.client_cancelled)
            .field("cancelled_receipt", &self.cancelled_receipt)
            .field("sibling_stream", &self.sibling.stream)
            .field("sibling_body_eof", &self.sibling.body_eof)
            .field("sibling_reset_pending", &self.sibling.reset_pending)
            .field("sibling_exact", &self.sibling.exact)
            .field("sibling_receipt", &self.sibling.receipt)
            .field("parent_healthy", &self.parent_healthy)
            .finish()
    }
}

fn failure(value: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}
fn request(path: &str, ack_only: bool) -> Request<()> {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri(format!("https://example.com/{path}"));
    if ack_only {
        request = request
            .header(
                RELIABLE_DOWNLINK_HEADER_NAME,
                RELIABLE_DOWNLINK_HEADER_VALUE,
            )
            .header(
                RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
                RELIABLE_DOWNLINK_HEADER_VALUE,
            )
            .header(RELIABLE_DOWNLINK_ACK_HEADER_NAME, "0");
    }
    request.body(()).unwrap()
}

type Accepted = (Request<h2::RecvStream>, h2::server::SendResponse<Bytes>);

struct BeforeCancel {
    stream: u32,
    body: BodyObservation,
    reset_pending: bool,
}

struct AfterCancel {
    reset_before_send: h2::Reason,
    body: BodyObservation,
    original_send_error: String,
    send_error: SendErrorObservation,
    reset_after_send: String,
    reset_after_send_cancel: bool,
    body_after_send_error: BodyObservation,
}

struct SiblingFacts {
    stream: u32,
    body_eof: bool,
    reset_pending: bool,
    exact: bool,
}

struct CompletionFacts {
    client_cancelled: bool,
    cancelled_receipt: H2RequestJoinOutcome,
    sibling_receipt: H2RequestJoinOutcome,
    parent_healthy: bool,
}

impl Facts {
    fn completed(
        before: BeforeCancel,
        after: AfterCancel,
        sibling: &SiblingFacts,
        completion: &CompletionFacts,
    ) -> Self {
        Self {
            stream: before.stream,
            body_before: before.body,
            body_after_cancel: after.body,
            body_after_send_error: after.body_after_send_error,
            reset: ResetObservation {
                before_pending: before.reset_pending,
                before_send: after.reset_before_send,
                after_send_cancel: after.reset_after_send_cancel,
                after_send: after.reset_after_send,
            },
            original_send_error: after.original_send_error,
            send_error: after.send_error,
            client_cancelled: completion.client_cancelled,
            cancelled_receipt: completion.cancelled_receipt,
            sibling: SiblingObservation {
                stream: sibling.stream,
                body_eof: sibling.body_eof,
                reset_pending: sibling.reset_pending,
                exact: sibling.exact,
                receipt: completion.sibling_receipt,
            },
            parent_healthy: completion.parent_healthy,
        }
    }
}

async fn exercise_cancelled_ack(
    pool: &NativeH2ParentPool,
    requests: &mut mpsc::Receiver<Accepted>,
) -> io::Result<Facts> {
    let cancellation = CancellationToken::new();
    let pending = stage_cancelled_ack(pool, &cancellation).await?;
    let receipt = pending.request_receipt();
    let mut waiting = Box::pin(pending.wait());
    let (mut ack_request, mut respond) = tokio::time::timeout(CONTROL_BOUND, requests.recv())
        .await
        .map_err(failure)?
        .ok_or_else(|| failure("ACK request was not accepted"))?;
    let before = sample_before_cancel(&mut ack_request, &mut respond, waiting.as_mut())?;

    let client_cancelled = cancel_open(&cancellation, waiting.as_mut()).await?;
    drop(waiting);
    let (reset_before_send, body_after_cancel) =
        sample_cancelled_reset(&mut ack_request, &mut respond).await?;
    let error = match respond.send_response(ack_response(), true) {
        Err(error) => error,
        Ok(sent) => {
            drop(sent);
            return Err(failure("response send unexpectedly succeeded after reset"));
        }
    };
    let original_send_error = format!("{error:?}");
    let send_error = SendErrorObservation::sample(&error);
    let after_reset = respond.poll_reset(&mut Context::from_waker(Waker::noop()));
    let after = AfterCancel::sample(
        reset_before_send,
        body_after_cancel,
        original_send_error,
        send_error,
        &after_reset,
        &mut ack_request,
    );
    drop((ack_request, respond));
    let cancelled_receipt = tokio::time::timeout(CONTROL_BOUND, receipt.wait_joined())
        .await
        .map_err(failure)?;

    // A separate ordinary GET has request-body EOS without reset and must
    // still complete exact response bytes on the same live connection.
    let sibling = pool
        .stage_streaming_request(
            PacketParent::Existing,
            request("sibling", false),
            CONTROL_BOUND,
            H2RequestCancellation::single(CancellationToken::new()),
            None,
        )
        .await
        .map_err(failure)?;
    let sibling_receipt = sibling.request_receipt();
    let (mut sibling_request, mut sibling_respond) =
        tokio::time::timeout(CONTROL_BOUND, requests.recv())
            .await
            .map_err(failure)?
            .ok_or_else(|| failure("sibling was not accepted"))?;
    let (mut sibling_facts, body) = send_sibling_reply(&mut sibling_request, &mut sibling_respond)?;
    drop((body, sibling_request, sibling_respond));
    let mut sibling = tokio::time::timeout(CONTROL_BOUND, sibling.wait())
        .await
        .map_err(failure)?
        .map_err(failure)?;
    let mut bytes = Vec::new();
    tokio::time::timeout(
        CONTROL_BOUND,
        collect_sibling(&mut sibling.body, &mut bytes),
    )
    .await
    .map_err(failure)??;
    sibling_facts.exact = bytes.as_slice() == b"sibling";
    drop(sibling);
    let sibling_receipt = tokio::time::timeout(CONTROL_BOUND, sibling_receipt.wait_joined())
        .await
        .map_err(failure)?;
    let parent_healthy = pool
        .inner
        .selection
        .lock()
        .unwrap()
        .current
        .as_ref()
        .is_some_and(|parent| parent.handle.is_healthy());
    Ok(Facts::completed(
        before,
        after,
        &sibling_facts,
        &CompletionFacts {
            client_cancelled,
            cancelled_receipt,
            sibling_receipt,
            parent_healthy,
        },
    ))
}

fn sample_before_cancel<F: std::future::Future>(
    ack_request: &mut Request<h2::RecvStream>,
    respond: &mut h2::server::SendResponse<Bytes>,
    waiting: std::pin::Pin<&mut F>,
) -> io::Result<BeforeCancel> {
    if ack_request.method() != Method::GET
        || !ack_request
            .headers()
            .contains_key(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME)
    {
        return Err(failure("expected the original finite ACK-only GET"));
    }
    let stream = respond.stream_id().as_u32();
    let body_before = observe_body_once(ack_request);
    let reset_before_pending = respond
        .poll_reset(&mut Context::from_waker(Waker::noop()))
        .is_pending();
    if !waiting
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending()
    {
        return Err(failure(
            "Native open was not Pending behind retained SendResponse",
        ));
    }

    Ok(BeforeCancel {
        stream,
        body: body_before,
        reset_pending: reset_before_pending,
    })
}

async fn cancel_open<F>(
    cancellation: &CancellationToken,
    waiting: std::pin::Pin<&mut F>,
) -> io::Result<bool>
where
    F: std::future::Future<
            Output = Result<
                crate::xhttp_native_response::NativeHttpResponse<AsyncH2Body>,
                H2StreamingOpenError,
            >,
        >,
{
    // Keeping the original response handle on this stack is the gate.
    // Cancellation travels through the real Native request authority; no
    // test-side send_reset or synthetic remote error is used.
    cancellation.cancel();
    let client_result = tokio::time::timeout(CONTROL_BOUND, waiting)
        .await
        .map_err(failure)?;
    let client_cancelled = matches!(client_result, Err(H2StreamingOpenError::Cancelled));
    drop(client_result);
    Ok(client_cancelled)
}

async fn stage_cancelled_ack(
    pool: &NativeH2ParentPool,
    cancellation: &CancellationToken,
) -> io::Result<NativeH2PendingResponse> {
    pool.stage_streaming_request(
        PacketParent::Existing,
        request("held-ack", true),
        CONTROL_BOUND,
        H2RequestCancellation::single(cancellation.clone()),
        None,
    )
    .await
    .map_err(failure)
}

async fn sample_cancelled_reset(
    ack_request: &mut Request<h2::RecvStream>,
    respond: &mut h2::server::SendResponse<Bytes>,
) -> io::Result<(h2::Reason, BodyObservation)> {
    let reset_before_send = tokio::time::timeout(
        CONTROL_BOUND,
        std::future::poll_fn(|cx| respond.poll_reset(cx)),
    )
    .await
    .map_err(failure)?
    .map_err(failure)?;
    let body_after_cancel = observe_body_once(ack_request);
    Ok((reset_before_send, body_after_cancel))
}

fn ack_response() -> http::Response<()> {
    http::Response::builder()
        .status(200)
        .header(
            RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME,
            RELIABLE_DOWNLINK_HEADER_VALUE,
        )
        .header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME, "0")
        .header(http::header::CACHE_CONTROL, "no-store")
        .body(())
        .unwrap()
}

impl SendErrorObservation {
    fn sample(error: &h2::Error) -> Self {
        let send_error_reason = error.reason();
        let send_error_remote = error.is_remote();
        let send_error_reset = error.is_reset();
        let send_error_io = error.is_io();
        Self {
            reason: send_error_reason,
            remote: send_error_remote,
            reset: send_error_reset,
            io: send_error_io,
        }
    }
}

impl AfterCancel {
    fn sample(
        reset_before_send: h2::Reason,
        body_after_cancel: BodyObservation,
        original_send_error: String,
        send_error: SendErrorObservation,
        after_reset: &Poll<Result<h2::Reason, h2::Error>>,
        ack_request: &mut Request<h2::RecvStream>,
    ) -> Self {
        let reset_after_send = format!("{after_reset:?}");
        let reset_after_send_cancel =
            matches!(after_reset, Poll::Ready(Ok(reason)) if *reason == h2::Reason::CANCEL);
        let body_after_send_error = observe_body_once(ack_request);
        Self {
            reset_before_send,
            body: body_after_cancel,
            original_send_error,
            send_error,
            reset_after_send,
            reset_after_send_cancel,
            body_after_send_error,
        }
    }
}

fn send_sibling_reply(
    sibling_request: &mut Request<h2::RecvStream>,
    sibling_respond: &mut h2::server::SendResponse<Bytes>,
) -> io::Result<(SiblingFacts, h2::SendStream<Bytes>)> {
    let sibling_stream = sibling_respond.stream_id().as_u32();
    let sibling_body_eof = matches!(observe_body_once(sibling_request), BodyObservation::Eof);
    let sibling_reset_pending = sibling_respond
        .poll_reset(&mut Context::from_waker(Waker::noop()))
        .is_pending();
    let mut body = sibling_respond
        .send_response(
            http::Response::builder().status(200).body(()).unwrap(),
            false,
        )
        .map_err(failure)?;
    body.send_data(Bytes::from_static(b"sibling"), true)
        .map_err(failure)?;
    Ok((
        SiblingFacts {
            stream: sibling_stream,
            body_eof: sibling_body_eof,
            reset_pending: sibling_reset_pending,
            exact: false,
        },
        body,
    ))
}

async fn collect_sibling(body: &mut AsyncH2Body, bytes: &mut Vec<u8>) -> io::Result<()> {
    let mut buffer = [0u8; 16];
    loop {
        let count = body.read(&mut buffer).await?;
        if count == 0 {
            return Ok::<_, io::Error>(());
        }
        bytes.extend_from_slice(&buffer[..count]);
        if bytes.len() > 16 {
            return Err(failure("sibling response exceeded exact bound"));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_cancelled_ack_preserves_remote_reset_after_response_send_failure() {
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    let (servers, mut incoming) = mpsc::unbounded_channel();
    let pool = NativeH2ParentPool::with_connector(
        NativeConnector::Duplex(servers),
        CancellationToken::new(),
        registry.clone(),
        None,
    );
    let (accepted, mut requests) = mpsc::channel(4);
    let mut peer = tokio::spawn(async move {
        let io = incoming
            .recv()
            .await
            .ok_or_else(|| failure("Native parent did not create its peer"))?;
        let mut builder = h2::server::Builder::new();
        builder.max_concurrent_streams(2);
        let mut connection = builder.handshake::<_, Bytes>(io).await.map_err(failure)?;
        while let Some(next) = connection.accept().await {
            accepted
                .send(next.map_err(failure)?)
                .await
                .map_err(failure)?;
        }
        Ok::<_, io::Error>(())
    });

    let outcome = exercise_cancelled_ack(&pool, &mut requests).await;

    drop(requests);
    drop(pool);
    let report = registry.shutdown().await;
    let peer_result = match tokio::time::timeout(CONTROL_BOUND, &mut peer).await {
        Ok(result) => result.map_err(failure).and_then(|result| result),
        Err(error) => {
            peer.abort();
            let _ = peer.await;
            Err(failure(error))
        }
    };
    eprintln!("NATIVE_CANCELLED_ACK facts={outcome:?} registry={report:?} peer={peer_result:?}");
    let facts = outcome.unwrap();
    peer_result.unwrap();
    eprintln!(
        "NATIVE_ACK_SEND_ERROR original={} reset_after={}",
        facts.original_send_error, facts.reset.after_send
    );
    assert_cancelled_ack_facts(&facts);
    assert_cancelled_ack_owners(&report);
}

fn assert_cancelled_ack_facts(facts: &Facts) {
    assert!(matches!(facts.body_before, BodyObservation::Eof));
    assert!(facts.reset.before_pending && facts.client_cancelled);
    assert_eq!(facts.reset.before_send, h2::Reason::CANCEL);
    assert!(facts.body_after_cancel.remote_cancel());
    assert!(facts.reset.after_send_cancel && facts.body_after_send_error.remote_cancel());
    // The original send error is retained verbatim in facts. Classification
    // is intentionally not inferred from its display/debug string.
    assert!(
        facts.send_error.reason.is_none()
            && !facts.send_error.remote
            && !facts.send_error.reset
            && !facts.send_error.io
    );
    assert_eq!(facts.cancelled_receipt, H2RequestJoinOutcome::Joined);
    assert_eq!(facts.sibling.receipt, H2RequestJoinOutcome::Joined);
    assert!(
        facts.sibling.stream != facts.stream
            && facts.sibling.body_eof
            && facts.sibling.reset_pending
            && facts.sibling.exact
            && facts.parent_healthy
    );
}

fn assert_cancelled_ack_owners(report: &NativeH2RegistryReport) {
    assert!(report.is_quiescent());
    assert_eq!(report.parent_tasks_started, 1);
    assert_eq!(report.h2_connections, 1);
    assert_eq!(report.reality_authenticated_connections, 0); // Real H2 Duplex, not a Reality claim.
    assert_eq!(report.request_tasks_started, 2);
    assert_eq!(report.request_tasks_joined, 2);
    assert_eq!(report.request_panics, 0);
    assert_eq!(report.parent_panics, 0);
}
