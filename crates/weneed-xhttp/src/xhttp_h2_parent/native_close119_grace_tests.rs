// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Original Native pool/registry grace expiry over one real H2 Duplex connection.
//! This is a runtime ownership/timer control, not Reality or TCP qualification.
use super::*;
use super::super::PARENT_CLOSE_GRACE;
use tokio::io::{DuplexStream, ReadBuf};

const WATCHDOG: Duration = Duration::from_secs(10);

#[derive(Default)]
struct ShutdownState {
    attempted: Option<Instant>,
    released: bool,
    ready: bool,
    waker: Option<Waker>,
}

#[derive(Default)]
struct PeerHold {
    state: Mutex<ShutdownState>,
    dropped: AtomicBool,
}

impl PeerHold {
    fn pending(&self, cx: &Context<'_>) -> bool {
        let mut state = self.state.lock().unwrap();
        state.attempted.get_or_insert_with(Instant::now);
        if state.released {
            return false;
        }
        state.waker = Some(cx.waker().clone());
        true
    }

    fn release(&self) {
        let wake = {
            let mut state = self.state.lock().unwrap();
            state.released = true;
            state.waker.take()
        };
        if let Some(wake) = wake {
            wake.wake();
        }
    }
}

struct HeldPeerIo {
    inner: tokio::io::DuplexStream,
    hold: Arc<PeerHold>,
}

impl AsyncRead for HeldPeerIo {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buffer: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buffer)
    }
}

impl AsyncWrite for HeldPeerIo {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, bytes)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.hold.pending(cx) {
            return Poll::Pending;
        }
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.hold.state.lock().unwrap().ready = true;
        }
        result
    }
}

impl Drop for HeldPeerIo {
    fn drop(&mut self) {
        self.hold.dropped.store(true, Ordering::Release);
    }
}

fn failure(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

fn ensure(condition: bool, error: &'static str) -> io::Result<()> {
    if condition { Ok(()) } else { Err(failure(error)) }
}

async fn serve_held_peer(
    mut incoming: mpsc::UnboundedReceiver<DuplexStream>,
    hold: Arc<PeerHold>,
) -> io::Result<()> {
    let inner = incoming.recv().await.ok_or_else(|| failure("original Duplex peer absent"))?;
    let mut connection = h2::server::handshake(HeldPeerIo { inner, hold })
        .await.map_err(failure)?;
    let (request, mut respond) = connection.accept().await
        .ok_or_else(|| failure("actual request absent"))?.map_err(failure)?;
    ensure(request.method() == Method::GET && request.body().is_end_stream(), "request changed")?;
    let mut response = respond.send_response(http::Response::new(()), false).map_err(failure)?;
    response.send_data(Bytes::from_static(b"grace"), true).map_err(failure)?;
    drop(response);
    drop(respond);
    drop(request);
    // The original server driver flushes the response and eventually invokes
    // this same IO owner's poll_shutdown. Only that operation is held Pending.
    if let Some(next) = connection.accept().await {
        next.map_err(failure)?;
        return Err(failure("unexpected second request"));
    }
    Ok(())
}

async fn complete_one_request(pool: &NativeH2ParentPool) -> io::Result<()> {
    let pending = pool.stage_streaming_request(
        PacketParent::Existing,
        Request::builder().method(Method::GET).uri("https://example.com/grace119").body(()).unwrap(),
        Duration::from_secs(2),
        H2RequestCancellation::single(CancellationToken::new()),
        None,
    ).await.map_err(|error| failure(format!("original stage: {error:?}")))?;
    let receipt = pending.request_receipt();
    let response = pending.wait().await.map_err(|error| failure(format!("original open: {error:?}")))?;
    ensure(response.status == 200, "response status changed")?;
    let mut body = response.body;
    let mut received = Vec::new();
    let mut bytes = [0; 8];
    loop {
        let count = body.read(&mut bytes).await?;
        if count == 0 { break; }
        received.extend_from_slice(&bytes[..count]);
        ensure(received.len() <= 5, "response overflow")?;
    }
    ensure(received == b"grace", "response bytes changed")?;
    drop(body);
    ensure(receipt.wait_joined().await == super::super::H2RequestJoinOutcome::Joined, "request did not join")
}

async fn observe_original_retirement(
    pool: NativeH2ParentPool,
    registry: &NativeH2ParentRegistry,
) -> io::Result<(Instant, Duration, NativeH2RegistryReport)> {
    complete_one_request(&pool).await?;
    let retired_at = Instant::now();
    drop(pool); // Sole command owner; no retire(), cancel(), or registry.shutdown().
    let report = std::future::poll_fn(|cx| {
        // Reuse the original reaper without shutdown()'s stop.cancel().
        registry.inner.poll_reap(cx, false);
        let report = registry.snapshot();
        if report.parent_tasks_started == 1 && report.is_quiescent() {
            Poll::Ready(report)
        } else {
            Poll::Pending
        }
    }).await;
    Ok((retired_at, retired_at.elapsed(), report))
}

fn verify_original_expiry(
    retired_at: Instant,
    elapsed: Duration,
    report: &NativeH2RegistryReport,
    peer_attempted: Option<Instant>,
    peer_still_held: bool,
    stop_cancelled: bool,
) -> io::Result<()> {
    ensure(elapsed >= PARENT_CLOSE_GRACE, "parent returned before its original grace expired")?;
    ensure(peer_still_held && peer_attempted.is_some_and(|at| at >= retired_at), "peer was not held at original shutdown")?;
    ensure(!stop_cancelled && report.is_quiescent(), "test cancellation replaced natural retirement")?;
    ensure(
        report.parent_tasks_started == 1 && report.parent_tasks_joined == 1
            && report.parent_tasks_finished == 1 && report.h2_connections == 1
            && report.reality_authenticated_connections == 0
            && report.streams_opened == 1 && report.request_tasks_started == 1
            && report.request_tasks_joined == 1 && report.connection_tasks_started == 1
            && report.connection_tasks_joined == 1 && report.expected_connection_aborts == 1
            && report.connection_errors == 0 && report.parent_panics == 0
            && report.request_panics == 0 && report.parent_tasks_cancelled_joined == 0
            && report.request_tasks_cancelled_joined == 0
            && report.control_frames.io_instances_attached == 1
            && report.control_frames.io_instances_drop_started == 1,
        "original grace abort/join/owner population differs",
    )
}

#[tokio::test(flavor = "current_thread")]
async fn native_pool_retirement_uses_original_three_second_grace_then_abort_join() -> io::Result<()> {
    assert_eq!(PARENT_CLOSE_GRACE, Duration::from_secs(3));
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    let (servers, incoming) = mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let pool = NativeH2ParentPool::with_connector(NativeConnector::Duplex(servers), stop.clone(), registry.clone(), None);
    let hold = Arc::new(PeerHold::default());
    let mut peer = tokio::spawn(serve_held_peer(incoming, Arc::clone(&hold)));
    // Timeout is a fixture failure only. It is never passed to the product.
    let observed = tokio::time::timeout(WATCHDOG, observe_original_retirement(pool, &registry)).await;
    let (attempted, still_held) = {
        let state = hold.state.lock().unwrap();
        (state.attempted, !state.released && !state.ready && !hold.dropped.load(Ordering::Acquire))
    };
    let stop_before_cleanup = stop.is_cancelled();
    // Freeze the verdict first; release the fault peer only for cleanup.
    hold.release();
    let cleanup = registry.shutdown().await;
    let peer_result = tokio::time::timeout(WATCHDOG, &mut peer).await;
    if peer_result.is_err() { peer.abort(); let _ = peer.await; }
    eprintln!("NATIVE_H2_GRACE119|observed={observed:?}|peer_shutdown_attempted={attempted:?}|peer_still_held_before_cleanup={still_held}|stop_cancelled_before_cleanup={stop_before_cleanup}|cleanup={cleanup:?}|peer={peer_result:?}|peer_io_dropped={}", hold.dropped.load(Ordering::Acquire));
    let (retired_at, elapsed, report) = observed.map_err(failure)??;
    verify_original_expiry(retired_at, elapsed, &report, attempted, still_held, stop_before_cleanup)?;
    peer_result.map_err(failure)?.map_err(failure)??;
    ensure(
        hold.dropped.load(Ordering::Acquire) && hold.state.lock().unwrap().ready
            && cleanup.is_quiescent()
            && cleanup.expected_connection_aborts == report.expected_connection_aborts,
        "fault peer/registry cleanup incomplete or cleanup manufactured another abort",
    )
}
