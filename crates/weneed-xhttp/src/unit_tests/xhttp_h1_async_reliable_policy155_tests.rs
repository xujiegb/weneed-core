// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Header-only real h2 controls. No body read/EOS qualification is manufactured.
use super::*;
use bytes::Bytes;
use std::sync::atomic::AtomicUsize;
use std::task::Poll;
use tokio::sync::{mpsc, oneshot};

struct HeaderBody { _body: h2::RecvStream }
#[allow(
    clippy::unused_async_trait_impl,
    reason = "Header-only test stub rejects body reads immediately without awaiting"
)]
impl NativeResponseBody for HeaderBody {
    fn finish_establishment(&mut self) {}
    async fn ensure_read_ready(&mut self) -> io::Result<()> {
        Err(io::Error::other("header-only control must not read body"))
    }
    fn consume_ready(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        Err(io::Error::other("header-only control must not consume body"))
    }
    async fn read<'a>(&'a mut self, _: &'a mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("header-only control must not read fake EOF"))
    }
}

struct Transport {
    sender: h2::client::SendRequest<Bytes>,
    cancellation: CancellationToken,
    starts: Arc<AtomicUsize>,
    deadlines: Arc<Mutex<Vec<Instant>>>,
    header_ready: Arc<Notify>,
    completion_gate: Mutex<Option<oneshot::Receiver<()>>>,
}
impl AsyncDownlinkTransport for Transport {
    type Body = HeaderBody;
    fn supports_normal_ack_stop(&self) -> bool { true }
    fn open(&self, _: PacketParent, _: Request<()>, _: Duration)
        -> AsyncDownlinkFuture<Result<NativeHttpResponse<HeaderBody>, DownlinkOpenError>>
    {
        Box::pin(async { Err(DownlinkOpenError::LocalConstruction) })
    }
    fn open_ack(
        &self, _: PacketParent, request: Request<()>, timeout: Duration,
        identity: AckStageIdentity, observer: Arc<dyn AckHeaderStageObserver>,
    ) -> AsyncDownlinkFuture<Result<NativeHttpResponse<HeaderBody>, DownlinkOpenError>> {
        let sender = self.sender.clone();
        let cancellation = self.cancellation.clone();
        let starts = Arc::clone(&self.starts);
        let deadlines = Arc::clone(&self.deadlines);
        let header_ready = Arc::clone(&self.header_ready);
        let gate = self.completion_gate.lock().unwrap().take();
        Box::pin(async move {
            starts.fetch_add(1, Ordering::SeqCst);
            // This is the test transport's one original header deadline.
            let deadline = Instant::now() + timeout;
            deadlines.lock().unwrap().push(deadline);
            let headers = async {
                let mut sender = sender.ready().await.map_err(|_| DownlinkOpenError::ConnectionLost)?;
                let (response, _) = sender.send_request(request, true)
                    .map_err(|_| DownlinkOpenError::Transport)?;
                observer.header_stage_started(identity);
                let response = response.await.map_err(|_| DownlinkOpenError::Transport)?;
                header_ready.notify_one();
                if let Some(gate) = gate {
                    gate.await.map_err(|_| DownlinkOpenError::Cancelled)?;
                }
                let (parts, body) = response.into_parts();
                Ok(NativeHttpResponse { status: parts.status.as_u16(), headers: parts.headers, body: HeaderBody { _body: body } })
            };
            tokio::select! {
                biased;
                () = cancellation.cancelled() => Err(DownlinkOpenError::Cancelled),
                response = tokio::time::timeout_at(deadline.into(), headers) =>
                    response.unwrap_or(Err(DownlinkOpenError::TimedOut)),
            }
        })
    }
}

struct Harness {
    execution: AckExecution<HeaderBody>,
    transport: Arc<Transport>,
    shared: Arc<SharedAcks>,
    caller: CancellationToken,
    incoming: mpsc::UnboundedReceiver<h2::server::SendResponse<Bytes>>,
    client: JoinHandle<Result<(), h2::Error>>,
    server: JoinHandle<()>,
    timer: crate::xhttp_h1_async_timer::AckCheckTimer,
    release: Option<oneshot::Sender<()>>,
}
impl Harness {
    async fn new(gated: bool) -> Self {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (accepted, incoming) = mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            while let Some(request) = connection.accept().await {
                let (request, response) = request.unwrap();
                assert_eq!(request.method(), http::Method::GET);
                drop(request);
                if accepted.send(response).is_err() { break; }
            }
        });
        let (sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let client = tokio::spawn(connection);
        let caller = CancellationToken::new();
        let (release, gate) = if gated {
            let (release, gate) = oneshot::channel();
            (Some(release), Some(gate))
        } else { (None, None) };
        let transport = Arc::new(Transport {
            sender, cancellation: caller.clone(), starts: Arc::new(AtomicUsize::new(0)),
            deadlines: Arc::new(Mutex::new(Vec::new())), header_ready: Arc::new(Notify::new()),
            completion_gate: Mutex::new(gate),
        });
        let shared = SharedAcks::initial(&HeaderMap::new(), Arc::new(H2XmuxAckSlowProbeLimiter::default()));
        shared.controller.lock().unwrap().note_delivered(1 << 20, Duration::ZERO);
        let timer = crate::xhttp_h1_async_timer::AckCheckTimer::new(1).unwrap();
        let execution = AckExecution {
            shared: Arc::clone(&shared), transport: transport.clone(),
            template: DownlinkRequestTemplate::from_request(Request::builder()
                .uri("http://fixture.invalid/xhttp/session").body(()).unwrap()).unwrap(),
            cancellation: XhttpRequestCancellation::single(caller.clone()),
            timer: timer.handle(), observer: None, timing: None, started: Instant::now(),
        };
        Self { execution, transport, shared, caller, incoming, client, server, timer, release }
    }
    fn stage(&self) -> PendingAck {
        self.execution.prepare(AsyncAckCheckCause::Initial, None).unwrap().unwrap()
    }
    async fn start(&mut self, stage: &mut Option<PendingAck>) -> h2::server::SendResponse<Bytes> {
        {
            let wait = wait_ack_observed(stage, &self.shared, true);
            tokio::pin!(wait);
            std::future::poll_fn(|cx| {
                assert!(wait.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            }).await;
        }
        let response = tokio::time::timeout(Duration::from_secs(3), self.incoming.recv())
            .await.unwrap().unwrap();
        assert_eq!(*self.shared.header_stage.lock().unwrap(), Some(stage.as_ref().unwrap().identity));
        response
    }
    async fn finish(mut self, stage: Option<PendingAck>) {
        drop(stage);
        self.shared.controller.lock().unwrap().close();
        drop(self.execution);
        drop(self.transport);
        // Fixture connection tasks only, after the tested ACK boundary.
        self.client.abort(); self.server.abort();
        let _ = self.client.await; let _ = self.server.await;
        self.timer.shutdown().unwrap();
    }
}

#[tokio::test(flavor = "current_thread")]
async fn policy155_normal_stop_keeps_same_real_h2_header_stage() {
    let mut h = Harness::new(false).await;
    let mut stage = Some(h.stage());
    let mut peer = h.start(&mut stage).await;
    let deadline = h.transport.deadlines.lock().unwrap()[0];
    h.shared.request_normal_ack_stop();
    {
        let stop = h.execution.finish_existing_header_stage(&mut stage);
        tokio::pin!(stop);
        std::future::poll_fn(|cx| { assert!(stop.as_mut().poll(cx).is_pending()); Poll::Ready(()) }).await;
        peer.send_response(http::Response::builder().status(200).body(()).unwrap(), true).unwrap();
        tokio::time::timeout(Duration::from_secs(3), stop).await.unwrap().unwrap();
    }
    assert!(stage.is_none());
    assert_eq!(h.transport.starts.load(Ordering::SeqCst), 1);
    assert_eq!(*h.transport.deadlines.lock().unwrap(), vec![deadline]);
    assert_eq!(h.shared.controller.lock().unwrap().snapshot().acknowledged, 1 << 20);
    assert!(h.incoming.try_recv().is_err());
    h.finish(stage).await;
}

#[tokio::test(flavor = "current_thread")]
async fn policy155_unmarked_future_never_starts_after_normal_stop() {
    let h = Harness::new(false).await;
    let mut stage = Some(h.stage());
    assert!(h.shared.header_stage.lock().unwrap().is_none());
    h.shared.request_normal_ack_stop();
    h.execution.finish_existing_header_stage(&mut stage).await.unwrap();
    assert!(stage.is_none());
    assert_eq!(h.transport.starts.load(Ordering::SeqCst), 0);
    assert!(h.transport.deadlines.lock().unwrap().is_empty());
    h.finish(stage).await;
}

#[tokio::test(flavor = "current_thread")]
async fn policy155_caller_cancel_wins_coready_header_completion() {
    let mut h = Harness::new(true).await;
    let mut stage = Some(h.stage());
    let mut peer = h.start(&mut stage).await;
    peer.send_response(http::Response::builder().status(200).body(()).unwrap(), true).unwrap();
    // Poll the original future until real headers arrive; the test gate holds
    // only publication of that already-received result, never invents headers.
    {
        let wait = wait_ack_observed(&mut stage, &h.shared, true);
        tokio::pin!(wait);
        tokio::select! {
            biased;
            () = h.transport.header_ready.notified() => {},
            _ = &mut wait => panic!("header publication gate was bypassed"),
            () = tokio::time::sleep(Duration::from_secs(3)) => panic!("real headers absent"),
        }
    }
    h.shared.request_normal_ack_stop();
    {
        let stop = h.execution.finish_existing_header_stage(&mut stage);
        tokio::pin!(stop);
        // Enter the normal drain before either branch is ready. This covers
        // resumed select priority, not just the function's pre-cancel check.
        std::future::poll_fn(|cx| {
            assert!(stop.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        }).await;
        h.release.take().unwrap().send(()).unwrap();
        h.caller.cancel();
        stop.await.unwrap();
    }
    assert!(stage.is_some(), "cancel must not publish a completed ACK");
    assert_eq!(h.shared.controller.lock().unwrap().snapshot().acknowledged, 0);
    assert_eq!(h.transport.starts.load(Ordering::SeqCst), 1);
    h.finish(stage).await;
}

#[tokio::test(flavor = "current_thread")]
async fn policy155_elapsed_header_deadline_is_not_restarted_by_normal_stop() {
    let mut h = Harness::new(false).await;
    let mut stage = Some(h.stage());
    let peer = h.start(&mut stage).await;
    let original = h.transport.deadlines.lock().unwrap()[0];
    // Wait for the original test transport deadline, not a new drain budget.
    tokio::time::sleep_until(original.into()).await;
    h.shared.request_normal_ack_stop();
    tokio::time::timeout(Duration::from_millis(200), h.execution.finish_existing_header_stage(&mut stage))
        .await.expect("normal stop restarted the elapsed header deadline").unwrap();
    assert!(stage.is_none());
    assert_eq!(*h.transport.deadlines.lock().unwrap(), vec![original]);
    assert_eq!(h.transport.starts.load(Ordering::SeqCst), 1);
    assert_eq!(h.shared.controller.lock().unwrap().snapshot().acknowledged, 0);
    h.shared.check().unwrap(); // Original HTTP-open failure classification is Retryable.
    drop(peer);
    h.finish(stage).await;
}

#[tokio::test(flavor = "current_thread")]
async fn policy155_stop_between_select_polls_blocks_unmarked_transport_poll() {
    let h = Harness::new(false).await;
    let mut stage = Some(h.stage());
    {
        let stop = wait_normal_ack_stop(&h.shared);
        tokio::pin!(stop);
        std::future::poll_fn(|cx| { assert!(stop.as_mut().poll(cx).is_pending()); Poll::Ready(()) }).await;
        let shared = Arc::clone(&h.shared);
        std::thread::spawn(move || shared.request_normal_ack_stop()).join().unwrap();
        let wait = wait_ack_observed(&mut stage, &h.shared, true);
        tokio::pin!(wait);
        std::future::poll_fn(|cx| { assert!(wait.as_mut().poll(cx).is_pending()); Poll::Ready(()) }).await;
    }
    assert_eq!(h.transport.starts.load(Ordering::SeqCst), 0);
    assert!(h.transport.deadlines.lock().unwrap().is_empty());
    h.execution.finish_existing_header_stage(&mut stage).await.unwrap();
    h.finish(stage).await;
}
