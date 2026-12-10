// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Wire regressions for admission cancellation and retirement of a replaced sink.

use super::*;
use bytes::Buf as _;

const WIRE_BUDGET: Duration = Duration::from_secs(10);
const RESPONSE_CAP: usize = 4096;
// HEADERS(type=1, length=29), QPACK prefix(0,0), static GET/https,
// literal values using static :authority/:path names. No dynamic table state.
const PARTIAL_REQUEST: &[u8] = b"\x01\x1d\x00\x00\xd1\xd7\x50\x07h3.test\x51\x0e/outside-xhttp";

pub(super) async fn within_wire<F: std::future::Future>(
    deadline: tokio::time::Instant,
    stage: &str,
    future: F,
) -> Result<F::Output, String> {
    let now = tokio::time::Instant::now();
    if now >= deadline {
        return Err(format!("{stage}: absolute wire deadline expired"));
    }
    let deadline = deadline.min(now + REQUEST_RETIRE_BUDGET);
    tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| format!("{stage}: bounded wait expired"))
}

type ApplicationReadResult = (XhttpH2ApplicationSession, std::io::Result<Vec<u8>>);

// A real blocking application reader owns the exact registry generation. Its
// EOF, joined worker, actor termination, and stale writer rejection are checked
// independently of HTTP request completion and of endpoint shutdown.
pub(super) struct ApplicationProbe {
    pub(super) downlink: crate::XhttpH2ApplicationDownlink,
    pub(super) actor: crate::RealityH2ReliableDownlinkServer,
    done: tokio::sync::oneshot::Receiver<()>,
    uploaded: tokio::sync::watch::Receiver<usize>,
    worker: Option<std::thread::JoinHandle<ApplicationReadResult>>,
}

impl ApplicationProbe {
    pub(super) fn reader_finished(&self) -> bool {
        self.worker
            .as_ref()
            .is_none_or(std::thread::JoinHandle::is_finished)
    }

    pub(super) fn new(mut application: XhttpH2ApplicationSession) -> Self {
        let downlink = application.downlink();
        let actor = downlink.server_for_test();
        let (finished, done) = tokio::sync::oneshot::channel();
        let (progress, uploaded) = tokio::sync::watch::channel(0);
        let worker = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let mut buffer = [0; 256];
            let result = loop {
                match application.read(&mut buffer) {
                    Ok(0) => break Ok(bytes),
                    Ok(length) => {
                        bytes.extend_from_slice(&buffer[..length]);
                        progress.send_replace(bytes.len());
                    }
                    Err(error) => break Err(error),
                }
            };
            let _ = finished.send(());
            (application, result)
        });
        Self {
            downlink,
            actor,
            done,
            uploaded,
            worker: Some(worker),
        }
    }

    pub(super) async fn wait_uploaded(&mut self, expected: usize) -> Result<(), String> {
        within_wire(
            tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
            "application consumes exact upload before Close",
            async {
                loop {
                    if *self.uploaded.borrow_and_update() >= expected {
                        return Ok(());
                    }
                    self.uploaded
                        .changed()
                        .await
                        .map_err(|error| error.to_string())?;
                }
            },
        )
        .await?
    }

    pub(super) async fn retire(
        &mut self,
        deadline: tokio::time::Instant,
        expected: &[u8],
    ) -> Result<(), String> {
        within_wire(deadline, "application upload EOF", &mut self.done)
            .await?
            .map_err(|error| format!("application worker completion: {error:?}"))?;
        let (application, bytes) = self
            .worker
            .take()
            .ok_or("application worker already joined")?
            .join()
            .map_err(|_| "application worker panicked".to_owned())?;
        within_wire(deadline, "application owner close", application.close())
            .await?
            .map_err(|error| format!("application owner close: {error:?}"))?;
        let reason = within_wire(
            deadline,
            "application actor exit",
            self.actor.wait_terminated(),
        )
        .await?;
        if !matches!(
            reason,
            crate::ReliableDownlinkServerTermination::Closed
                | crate::ReliableDownlinkServerTermination::RecoveryExpired
        ) {
            return Err(format!(
                "application actor did not retire normally: {reason:?}"
            ));
        }
        let late_write = within_wire(
            deadline,
            "retired application lease rejects writes",
            self.downlink
                .write(Bytes::from_static(b"must-not-be-admitted")),
        )
        .await?;
        if !matches!(
            late_write,
            Err(crate::RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
        ) {
            return Err(format!(
                "retired application lease accepted work: {late_write:?}"
            ));
        }
        let bytes = bytes.map_err(|error| format!("application upload read: {error:?}"))?;
        if bytes != expected {
            return Err(format!("application upload mismatch: {bytes:?}"));
        }
        Ok(())
    }

    pub(super) async fn close(
        &mut self,
        deadline: tokio::time::Instant,
        expected: &[u8],
    ) -> Result<(), String> {
        within_wire(
            deadline,
            "application close",
            self.downlink.close_application(),
        )
        .await?
        .map_err(|error| format!("application close: {error:?}"))?;
        self.retire(deadline, expected).await
    }
}

impl Drop for ApplicationProbe {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            // Failure containment only; the original timeout/error is retained.
            self.downlink.abort_application();
            let _ = worker.join();
        }
    }
}

async fn close_application_before(
    application: &mut Option<ApplicationProbe>,
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    if let Some(mut application) = application.take() {
        application.close(deadline, &[]).await?;
    }
    Ok(())
}

async fn close_application(application: &mut Option<ApplicationProbe>) -> Result<(), String> {
    close_application_before(
        application,
        tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
    )
    .await
}

pub(super) async fn take_application_bounded(
    harness: &Harness,
) -> Result<XhttpH2ApplicationSession, String> {
    let mut pending = std::pin::pin!(harness.take_application());
    // The inherited setup helper contains assertions. Preserve their failure
    // as data too, so neither an assertion nor its timeout skips owned cleanup.
    let guarded = std::future::poll_fn(|context| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            std::future::Future::poll(pending.as_mut(), context)
        })) {
            Ok(std::task::Poll::Ready(application)) => std::task::Poll::Ready(Ok(application)),
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Err(_) => {
                std::task::Poll::Ready(Err("initial application handoff panicked".to_owned()))
            }
        }
    });
    within_wire(
        tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
        "initial application handoff",
        guarded,
    )
    .await?
}

fn frame_varint(bytes: &[u8], cursor: &mut usize) -> Result<u64, String> {
    let first = *bytes.get(*cursor).ok_or("truncated frame varint")?;
    let width = 1_usize << (first >> 6);
    let end = cursor
        .checked_add(width)
        .filter(|end| *end <= bytes.len())
        .ok_or("truncated frame varint")?;
    let mut value = u64::from(first & 0x3f);
    for byte in &bytes[*cursor + 1..end] {
        value = (value << 8) | u64::from(*byte);
    }
    *cursor = end;
    Ok(value)
}

fn check_complete_not_found(bytes: &[u8]) -> Result<(), String> {
    let mut cursor = 0;
    let mut headers = 0;
    while cursor < bytes.len() {
        let kind = frame_varint(bytes, &mut cursor)?;
        let len = usize::try_from(frame_varint(bytes, &mut cursor)?)
            .map_err(|error| format!("frame length: {error:?}"))?;
        let end = cursor
            .checked_add(len)
            .filter(|end| *end <= bytes.len())
            .ok_or("truncated response frame")?;
        let payload = &bytes[cursor..end];
        match kind {
            1 if headers == 0 && payload == [0x00, 0x00, 0xdb] => headers += 1,
            0 if headers == 1 && payload.is_empty() => {}
            // The fixed h3 encoder may append its reserved GREASE frame at FIN.
            value if value >= 0x21 && (value - 0x21).is_multiple_of(0x1f) => {}
            _ => return Err(format!("unexpected 404 response frame {kind}: {payload:?}")),
        }
        cursor = end;
    }
    if headers != 1 {
        return Err("response did not contain the complete static :status 404 block".to_owned());
    }
    Ok(())
}

async fn exercise_partial_headers(
    connection: &quinn::Connection,
    observer: &crate::XhttpH3PacketEndpointObserver,
    application: &mut Option<ApplicationProbe>,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + WIRE_BUDGET;
    let (mut sending, mut receiving) =
        within_wire(deadline, "open partial request", connection.open_bi())
            .await?
            .map_err(|error| format!("open partial request: {error:?}"))?;
    within_wire(
        deadline,
        "write HEADERS prefix",
        sending.write_all(&PARTIAL_REQUEST[..3]),
    )
    .await?
    .map_err(|error| format!("write HEADERS prefix: {error:?}"))?;
    within_wire(
        deadline,
        "partial resolver admitted",
        observer.wait_live_requests(2),
    )
    .await?;
    if observer.snapshot().completed_requests != 0 {
        return Err("first request retired before the independent close trigger".to_owned());
    }
    let retire_deadline = tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET;
    close_application_before(application, retire_deadline).await?;
    within_wire(
        retire_deadline,
        "first request retired",
        observer.wait_completed_requests(1),
    )
    .await?;
    // Only after the other request has ended do we complete this request's head.
    let deadline = tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET;
    within_wire(
        deadline,
        "write remaining HEADERS",
        sending.write_all(&PARTIAL_REQUEST[3..]),
    )
    .await?
    .map_err(|error| format!("write remaining HEADERS: {error:?}"))?;
    sending
        .finish()
        .map_err(|error| format!("request FIN: {error:?}"))?;
    let response = within_wire(
        deadline,
        "read complete raw response",
        receiving.read_to_end(RESPONSE_CAP),
    )
    .await?
    .map_err(|error| format!("read complete raw response: {error:?}"))?;
    check_complete_not_found(&response)?;
    within_wire(
        deadline,
        "second request retired",
        observer.wait_completed_requests(2),
    )
    .await?;
    Ok(())
}

// Both endpoint owners are closed before inspecting either result. A client
// failure therefore cannot skip the server's explicit terminal attempt.
pub(super) fn close_fixture(harness: Harness, pool: H3SharedPool) -> Result<(), String> {
    let client = blocking(move || {
        pool.take()
            .ok_or("client pool disappeared")?
            .shutdown()
            .map(|report| report.snapshot())
            .map_err(|error| format!("client terminal: {error:?}"))
    });
    let server = blocking(move || {
        harness
            .server
            .shutdown()
            .map(|report| (report.transport(), report.live_sessions()))
            .map_err(|error| format!("server terminal: {error:?}"))
    });
    if client != Ok(Snapshot::ZERO) || server != Ok((Snapshot::ZERO, 0)) {
        return Err(format!(
            "owned terminal results: client={client:?}; server={server:?}"
        ));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn completing_request_preserves_another_partial_header_admission() {
    let harness = Harness::start();
    let pool = harness.pool();
    let observer = harness.server.observer();
    let raw = match open_initial_downlink(&harness, &pool, "partial-admission-parent") {
        Ok(raw) => raw,
        Err(error) => {
            let terminal = close_fixture(harness, pool);
            panic!("initial downlink: {error}; terminal={terminal:?}");
        }
    };
    let identity = raw.connection.stable_id();
    let application = take_application_bounded(&harness)
        .await
        .map(ApplicationProbe::new);
    let (outcome, application_cleanup, first_drain, parent_healthy) = blocking(move || {
        let RawDownlink {
            island,
            drive,
            connection,
            mut stream,
        } = raw;
        let mut application = application.map(Some);
        drive_block_on(&island, &drive, async {
            let outcome = match &mut application {
                Ok(application) => {
                    exercise_partial_headers(&connection, &observer, application).await
                }
                Err(error) => Err(error.clone()),
            };
            let application_cleanup = match &mut application {
                Ok(application) => close_application(application).await,
                Err(_) => Ok(()),
            };
            let first_drain = within_wire(
                tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
                "first response drain",
                weneed_h3_transport::client::recv_full_body(&mut stream),
            )
            .await
            .and_then(|result| result.map_err(|error| format!("first response drain: {error:?}")))
            .and_then(|bytes| {
                let mut trace = ReliableTrace::new();
                trace.append(&bytes)?;
                trace.finish(&[])
            });
            if first_drain.is_err() {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            }
            let parent_healthy = connection.close_reason().is_none()
                && observer.snapshot().accepted_connections == 1;
            (outcome, application_cleanup, first_drain, parent_healthy)
        })
    });
    let leases_retired = harness.server.session_count() == 0;
    let independent_request = independent_request_on_parent(&harness, &pool, identity).await;
    let terminal = close_fixture(harness, pool);
    assert!(outcome.is_ok(), "{outcome:?}; terminal={terminal:?}");
    assert!(application_cleanup.is_ok(), "{application_cleanup:?}");
    assert!(first_drain.is_ok(), "{first_drain:?}");
    assert!(parent_healthy, "partial admission retired its QUIC parent");
    assert!(
        leases_retired,
        "partial admission left its first session registered"
    );
    assert!(independent_request.is_ok(), "{independent_request:?}");
    assert!(terminal.is_ok(), "{terminal:?}");
}

pub(super) fn open_initial_downlink(
    harness: &Harness,
    pool: &H3SharedPool,
    session: &str,
) -> Result<RawDownlink, String> {
    let mut request = harness.reliable_get(session);
    insert(&mut request, RELIABLE, "1");
    open_raw_request(pool, request, Bytes::new(), StatusCode::OK).map(|(raw, _)| raw)
}

fn open_resume_with_ack(
    harness: &Harness,
    pool: &H3SharedPool,
    session: &str,
) -> Result<RawDownlink, String> {
    let mut request = harness.reliable_get(session);
    insert(&mut request, RELIABLE, "1");
    insert(&mut request, ACK, "0");
    open_raw_request(pool, request, Bytes::new(), StatusCode::OK).map(|(raw, _)| raw)
}

pub(super) fn open_raw_request(
    pool: &H3SharedPool,
    request: Request<()>,
    body: Bytes,
    expected: StatusCode,
) -> Result<(RawDownlink, HeaderMap), String> {
    let pool = Arc::clone(pool);
    blocking(move || {
        let lease = pool
            .lock_pool()
            .as_mut()
            .ok_or("client pool disappeared")?
            .acquire_with_cancellations(PacketParent::Existing, None, None)
            .map_err(|error| format!("request lease: {error:?}"))?;
        let (island, drive, connection, mut sender) = lease.into_stream_parts();
        let (stream, headers) = drive_block_on(&island, &drive, async {
            let deadline = tokio::time::Instant::now() + WIRE_BUDGET;
            let mut stream = within_wire(deadline, "send request", sender.send_request(request))
                .await?
                .map_err(|error| format!("send request: {error:?}"))?;
            if !body.is_empty() {
                within_wire(deadline, "request body", stream.send_data(body))
                    .await?
                    .map_err(|error| format!("request body: {error:?}"))?;
            }
            within_wire(deadline, "request FIN", stream.finish())
                .await?
                .map_err(|error| format!("request FIN: {error:?}"))?;
            let response = within_wire(deadline, "response head", stream.recv_response())
                .await?
                .map_err(|error| format!("response head: {error:?}"))?;
            if response.status() != expected {
                return Err(format!(
                    "request returned {}, expected {expected}",
                    response.status()
                ));
            }
            Ok((stream, response.headers().clone()))
        })?;
        Ok((
            RawDownlink {
                island,
                drive,
                connection,
                stream,
            },
            headers,
        ))
    })
}

pub(super) async fn independent_request_on_parent(
    harness: &Harness,
    pool: &H3SharedPool,
    identity: usize,
) -> Result<(), String> {
    const BODY: &[u8] = b"fresh-upload-exact-body";
    const DOWNLINK: &[u8] = b"fresh-downlink-exact-body";
    let fresh = open_initial_downlink(harness, pool, "fresh-after-retirement")?;
    if fresh.connection.stable_id() != identity {
        return Err("fresh reliable session opened another QUIC connection".to_owned());
    }
    let mut application = ApplicationProbe::new(take_application_bounded(harness).await?);
    let request = Request::builder()
        .method(Method::POST)
        .uri(harness.absolute("/xhttp/fresh-after-retirement/0"))
        .header("Content-Length", BODY.len())
        .body(())
        .map_err(|error| format!("independent request: {error:?}"))?;
    let (raw, headers) = open_raw_request(pool, request, Bytes::from_static(BODY), StatusCode::OK)?;
    let ack_ok = headers
        .get("x-xhttp-packet-ack")
        .and_then(|value| value.to_str().ok())
        == Some("0");
    blocking(move || {
        let RawDownlink {
            island,
            drive,
            connection,
            mut stream,
        } = raw;
        let drained = drive_block_on(&island, &drive, async {
            let body = within_wire(
                tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
                "independent response drain",
                weneed_h3_transport::client::recv_full_body(&mut stream),
            )
            .await?
            .map_err(|error| format!("independent response drain: {error:?}"))?;
            if !body.is_empty() || !ack_ok {
                return Err(
                    "new session POST must ACK sequence 0 with an empty response body".to_owned(),
                );
            }
            Ok::<(), String>(())
        });
        drained?;
        if connection.stable_id() != identity || connection.close_reason().is_some() {
            return Err("independent request did not preserve the live QUIC parent".to_owned());
        }
        Ok(())
    })?;
    application.wait_uploaded(BODY.len()).await?;
    within_wire(
        tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET,
        "fresh application downlink write",
        application.downlink.write(Bytes::from_static(DOWNLINK)),
    )
    .await?
    .map_err(|error| format!("fresh downlink write: {error:?}"))?;
    let deadline = tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET;
    application.close(deadline, BODY).await?;
    let observer = harness.server.observer();
    let completed = observer.snapshot().accepted_requests;
    blocking(move || {
        let RawDownlink {
            island,
            drive,
            connection,
            mut stream,
        } = fresh;
        drive_block_on(&island, &drive, async {
            let bytes = within_wire(
                deadline,
                "fresh reliable response drain",
                weneed_h3_transport::client::recv_full_body(&mut stream),
            )
            .await?
            .map_err(|error| format!("fresh response drain: {error:?}"))?;
            let mut trace = ReliableTrace::new();
            trace.append(&bytes)?;
            trace.finish(DOWNLINK)?;
            within_wire(
                deadline,
                "fresh requests retired",
                observer.wait_completed_requests(completed),
            )
            .await?;
            if connection.close_reason().is_some()
                || observer.snapshot().accepted_connections != 1
                || observer.snapshot().transport.requests != 0
            {
                return Err(
                    "fresh reliable exchange lost its parent or retained request leases".to_owned(),
                );
            }
            Ok(())
        })
    })?;
    if harness.server.session_count() != 0 {
        return Err("fresh reliable exchange retained its application registry lease".to_owned());
    }
    Ok(())
}

pub(super) struct ReliableTrace {
    decoder: weneed_transport_core::downlink::DownlinkFrameDecoder,
    payload: Vec<u8>,
    next_offset: u64,
    hello: bool,
    closed: bool,
    // Bytes consumed since the last complete frame detect a truncated preface,
    // header or payload without reaching into the decoder's private state.
    pending_bytes: usize,
}

impl ReliableTrace {
    pub(super) fn new() -> Self {
        Self {
            decoder: weneed_transport_core::downlink::DownlinkFrameDecoder::new(),
            payload: Vec::new(),
            next_offset: 0,
            hello: false,
            closed: false,
            pending_bytes: 0,
        }
    }

    pub(super) fn append(&mut self, bytes: &[u8]) -> Result<(), String> {
        let mut consumed = 0;
        while consumed < bytes.len() {
            let decoded = self
                .decoder
                .push(&bytes[consumed..])
                .map_err(|error| format!("reliable response frame: {error:?}"))?;
            if decoded.consumed() == 0 {
                return Err("reliable decoder made no progress".to_owned());
            }
            consumed += decoded.consumed();
            self.pending_bytes = self
                .pending_bytes
                .checked_add(decoded.consumed())
                .ok_or("reliable pending byte count overflow")?;
            if let Some(frame) = decoded.into_frame() {
                self.pending_bytes = 0;
                self.frame(&frame)?;
            }
        }
        Ok(())
    }

    pub(super) async fn read_live_payload(
        &mut self,
        stream: &mut h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
        expected: &[u8],
    ) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET;
        while self.payload.len() < expected.len() {
            let mut chunk = within_wire(deadline, "live generation data", stream.recv_data())
                .await?
                .map_err(|error| format!("live generation data: {error:?}"))?
                .ok_or("live generation ended before its payload")?;
            self.append(&chunk.copy_to_bytes(chunk.remaining()))?;
        }
        if !self.hello || self.closed || self.payload != expected {
            return Err("live generation payload/order mismatch before Close".to_owned());
        }
        Ok(())
    }

    fn frame(
        &mut self,
        frame: &weneed_transport_core::downlink::DownlinkFrame,
    ) -> Result<(), String> {
        use weneed_transport_core::downlink::DownlinkFrameType;
        if self.closed {
            return Err("reliable frame followed Close".to_owned());
        }
        match frame.kind() {
            DownlinkFrameType::Hello if !self.hello && frame.value() == 0 => self.hello = true,
            DownlinkFrameType::Data if self.hello && frame.value() == self.next_offset => {
                let len =
                    u64::try_from(frame.payload().len()).map_err(|error| error.to_string())?;
                self.next_offset = self
                    .next_offset
                    .checked_add(len)
                    .ok_or("reliable offset overflow")?;
                self.payload.extend_from_slice(frame.payload());
            }
            DownlinkFrameType::Close if self.hello && frame.value() == self.next_offset => {
                self.closed = true;
            }
            DownlinkFrameType::Ping | DownlinkFrameType::Pong | DownlinkFrameType::Pad
                if self.hello => {}
            _ => return Err(format!("reliable ordering/offset violation: {frame:?}")),
        }
        Ok(())
    }

    pub(super) fn finish(&self, expected: &[u8]) -> Result<(), String> {
        if !self.hello || !self.closed || self.pending_bytes != 0 || self.payload != expected {
            return Err(format!(
                "incomplete reliable body: hello={}, close={}, pending={}, offset={}, payload={:?}",
                self.hello, self.closed, self.pending_bytes, self.next_offset, self.payload,
            ));
        }
        Ok(())
    }
}

async fn exercise_replaced_sink(
    connection: &quinn::Connection,
    observer: &crate::XhttpH3PacketEndpointObserver,
    new: &mut RawDownlink,
    application: &mut Option<ApplicationProbe>,
    identity: usize,
    expected: &'static [u8],
    deadline: tokio::time::Instant,
) -> Result<(), String> {
    if new.connection.stable_id() != identity {
        return Err("resume opened a different QUIC parent".to_owned());
    }
    within_wire(
        deadline,
        "old generation request retired",
        observer.wait_completed_requests(1),
    )
    .await?;
    if connection.close_reason().is_some() || observer.snapshot().transport.requests != 1 {
        return Err(
            "old generation retirement closed the parent or retained its request lease".to_owned(),
        );
    }
    within_wire(
        deadline,
        "new generation write",
        application
            .as_ref()
            .ok_or("application unavailable")?
            .downlink
            .write(Bytes::from_static(expected)),
    )
    .await?
    .map_err(|error| format!("new generation write: {error:?}"))?;
    let mut trace = ReliableTrace::new();
    // Prove the new sink delivers data while its application is still open.
    while trace.payload.len() < expected.len() {
        let mut chunk = within_wire(deadline, "new generation data", new.stream.recv_data())
            .await?
            .map_err(|error| format!("new generation data: {error:?}"))?
            .ok_or("new generation ended before its payload")?;
        let bytes = chunk.copy_to_bytes(chunk.remaining());
        trace.append(&bytes)?;
    }
    if trace.payload != expected || !trace.hello || trace.closed {
        return Err("new generation payload mismatch before Close".to_owned());
    }
    let deadline = tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET;
    close_application_before(application, deadline).await?;
    let tail = within_wire(
        deadline,
        "new generation drain",
        weneed_h3_transport::client::recv_full_body(&mut new.stream),
    )
    .await?
    .map_err(|error| format!("new generation drain: {error:?}"))?;
    trace.append(&tail)?;
    trace.finish(expected)?;
    within_wire(
        deadline,
        "new generation request retired",
        observer.wait_completed_requests(2),
    )
    .await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn legacy_resume_retires_old_sink_on_the_same_quic_parent() {
    const PAYLOAD: &[u8] = b"new-generation-exact-payload";
    let harness = Harness::start();
    let pool = harness.pool();
    let observer = harness.server.observer();
    let old = match open_initial_downlink(&harness, &pool, "legacy-replaced-sink") {
        Ok(raw) => raw,
        Err(error) => {
            let terminal = close_fixture(harness, pool);
            panic!("initial downlink: {error}; terminal={terminal:?}");
        }
    };
    let identity = old.connection.stable_id();
    let application = take_application_bounded(&harness)
        .await
        .map(ApplicationProbe::new);
    let replacement_deadline = tokio::time::Instant::now() + REQUEST_RETIRE_BUDGET;
    let resumed = open_resume_with_ack(&harness, &pool, "legacy-replaced-sink");
    let (outcome, application_cleanup, parent_healthy) = blocking(move || {
        let RawDownlink {
            island,
            drive,
            connection,
            stream: old_stream,
        } = old;
        let mut application = application.map(Some);
        let mut resumed = resumed;
        let result = drive_block_on(&island, &drive, async {
            let outcome = match (&mut resumed, &mut application) {
                (Ok(new), Ok(application)) => {
                    exercise_replaced_sink(
                        &connection,
                        &observer,
                        new,
                        application,
                        identity,
                        PAYLOAD,
                        replacement_deadline,
                    )
                    .await
                }
                (Err(error), _) | (_, Err(error)) => Err(error.clone()),
            };
            let application_cleanup = match &mut application {
                Ok(application) => close_application(application).await,
                Err(_) => Ok(()),
            };
            let parent_healthy = connection.close_reason().is_none()
                && observer.snapshot().accepted_connections == 1;
            (outcome, application_cleanup, parent_healthy)
        });
        // Keep both generations alive through the retirement and exact-data checks.
        drop(old_stream);
        drop(resumed);
        result
    });
    let leases_retired = harness.server.session_count() == 0;
    let independent_request = independent_request_on_parent(&harness, &pool, identity).await;
    let terminal = close_fixture(harness, pool);
    assert!(outcome.is_ok(), "{outcome:?}; terminal={terminal:?}");
    assert!(application_cleanup.is_ok(), "{application_cleanup:?}");
    assert!(parent_healthy, "sink replacement closed its QUIC parent");
    assert!(
        leases_retired,
        "sink replacement left its session registered"
    );
    assert!(independent_request.is_ok(), "{independent_request:?}");
    assert!(terminal.is_ok(), "{terminal:?}");
}
