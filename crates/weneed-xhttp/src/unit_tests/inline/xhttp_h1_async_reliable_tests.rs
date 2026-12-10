// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::poll_fn;
use std::sync::atomic::AtomicUsize;
use std::task::Poll;

use http::HeaderValue;
use http::header::HeaderName;
use tokio::sync::oneshot;
use weneed_transport_core::downlink::{
    DownlinkCapability, DownlinkFrame, DownlinkFrameType,
    RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME, RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME,
    RELIABLE_DOWNLINK_CLOSE_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_NAME,
};

use super::*;
use crate::xhttp_h1_async_timer::AckCheckTimer;
use crate::xhttp_h1_client::asynchronous::AsyncH1Response;

#[derive(Default)]
struct TestTasks {
    retired: Mutex<Vec<AsyncDownlinkFuture<()>>>,
}

impl AsyncDownlinkTasks for TestTasks {
    fn spawn(&self, future: AsyncDownlinkFuture<()>) -> io::Result<JoinHandle<()>> {
        Ok(tokio::spawn(future))
    }

    fn retire(&self, future: AsyncDownlinkFuture<()>) {
        let mut retired = self.retired.lock().unwrap();
        assert!(retired.is_empty(), "test retirement capacity is one");
        retired.push(future);
    }
}

#[derive(Default)]
struct TestTransport {
    opened: AtomicUsize,
    dropped: Arc<AtomicUsize>,
    entered: Notify,
    block: bool,
}

struct OpenGuard(Arc<AtomicUsize>);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl AsyncDownlinkTransport for TestTransport {
    type Body = AsyncH1Body;
    fn open(
        &self,
        _parent: PacketParent,
        request: Request<()>,
        timeout: Duration,
    ) -> AsyncDownlinkFuture<Result<AsyncH1Response, DownlinkOpenError>> {
        self.opened.fetch_add(1, Ordering::SeqCst);
        if request
            .headers()
            .contains_key(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME)
        {
            assert_eq!(timeout, CLOSE_REQUEST_TIMEOUT);
        }
        let guard = OpenGuard(Arc::clone(&self.dropped));
        let block = self.block;
        self.entered.notify_one();
        Box::pin(async move {
            let _guard = guard;
            if block {
                pending::<()>().await;
            }
            Err(DownlinkOpenError::ConnectionLost)
        })
    }
}

fn request() -> Request<()> {
    Request::builder()
        .method(http::Method::GET)
        .uri("http://127.0.0.1/download/session")
        .body(())
        .unwrap()
}

fn shared_acks() -> Arc<SharedAcks> {
    Arc::new(SharedAcks {
        controller: Mutex::new(AckController::new(
            true,
            Arc::new(H2XmuxAckSlowProbeLimiter::default()),
        )),
        progress: Notify::new(),
        progress_version: AtomicU64::new(0),
        #[cfg(feature = "experimental-h2-async")]
        normal_stop_requested: std::sync::atomic::AtomicBool::new(false),
        #[cfg(feature = "experimental-h2-async")]
        normal_stop_changed: Notify::new(),
        #[cfg(feature = "experimental-h2-async")]
        normal_poll: Mutex::new(()),
        #[cfg(feature = "experimental-h2-async")]
        header_stage: Mutex::new(None),
        failure: Mutex::new(None),
        #[cfg(feature = "experimental-h2-async")]
        failure_observed: std::sync::atomic::AtomicBool::new(false),
    })
}

#[derive(Default)]
struct CheckStarted {
    entered: Notify,
}

impl AsyncAckObserver for CheckStarted {
    fn record(&self, observation: AsyncAckObservation) {
        if matches!(observation, AsyncAckObservation::Check { .. }) {
            self.entered.notify_one();
        }
    }
}

struct QualifiedTestObserver(crate::xhttp_h1_ack_qualification::H1AckQualificationSession);

impl AsyncAckObserver for QualifiedTestObserver {
    fn record(&self, _observation: AsyncAckObservation) {}

    fn qualification(
        &self,
    ) -> Option<crate::xhttp_h1_ack_qualification::H1AckQualificationSession> {
        Some(self.0.clone())
    }
}

#[tokio::test]
async fn actual_ack_execution_precancel_and_registration_race_never_submit() {
    use crate::xhttp_h1_ack_qualification::H1AckQualification;
    use crate::xhttp_h1_async_timer::AckCheckTimer;

    for precancel in [true, false] {
        for _repeat in 0..3 {
            let mut timer = AckCheckTimer::new(1).unwrap();
            let run = H1AckQualification::new(1, 150, 64).unwrap();
            let observation = run.session(0).unwrap();
            let cancellation = CancellationToken::new();
            let shared = shared_acks();
            if precancel {
                shared
                    .controller
                    .lock()
                    .unwrap()
                    .note_delivered(1 << 20, Duration::ZERO);
                cancellation.cancel();
            } else {
                let registered_cancel = cancellation.clone();
                let registered_shared = Arc::clone(&shared);
                observation.on_next_registration(move || {
                    registered_shared
                        .controller
                        .lock()
                        .unwrap()
                        .note_delivered(1 << 20, Duration::ZERO);
                    registered_cancel.cancel();
                });
            }
            let transport = Arc::new(TestTransport::default());
            let observer: Arc<dyn AsyncAckObserver> =
                Arc::new(QualifiedTestObserver(observation.clone()));
            let execution = AckExecution {
                shared: Arc::clone(&shared),
                transport: transport.clone(),
                template: DownlinkRequestTemplate::from_request(request()).unwrap(),
                cancellation: XhttpRequestCancellation::single(cancellation.clone()),
                timer: timer.handle(),
                observer: Some(Arc::clone(&observer)),
                #[cfg(feature = "experimental-h2-async")]
                timing: None,
                started: Instant::now(),
            };
            let mut task = tokio::spawn(async move {
                let mut exit = AckTaskExit {
                    shared: Arc::clone(&execution.shared),
                    observer: Some(observer),
                    #[cfg(feature = "experimental-h2-async")]
                    timing: None,
                    completed: false,
                };
                let result = execution.run().await;
                exit.completed = true;
                result
            });
            let completed = tokio::time::timeout(Duration::from_secs(1), &mut task).await;
            if completed.is_err() {
                task.abort();
                let _ = task.await;
                timer.shutdown().unwrap();
                panic!("actual ACK execution did not terminate within the control budget");
            }
            completed.unwrap().unwrap().unwrap();
            let state = shared.controller.lock().unwrap().snapshot();
            assert_eq!(state.fast_attempts, 0);
            assert!(!state.staging && !state.inflight);
            assert_eq!(transport.opened.load(Ordering::SeqCst), 0);
            let trace = observation.snapshot();
            assert!(!trace.ack_alive);
            assert_eq!(trace.waits_registered, u64::from(!precancel));
            assert_eq!(trace.invalid_transitions, 0);
            assert_eq!(timer.snapshot().active, 0);
            timer.shutdown().unwrap();
        }
    }
}

fn recovering_state() -> (DownlinkClient, ReconnectPlan) {
    let mut state = DownlinkClient::new();
    let start = state.start_initial(DownlinkCapability::ExactV1).unwrap();
    state
        .observe_frame(
            start.generation(),
            DownlinkFrame::new(DownlinkFrameType::Hello, 0, Vec::new()).unwrap(),
        )
        .unwrap();
    let DownlinkInterrupt::Reconnect(plan) = state
        .body_failed(
            start.generation(),
            DownlinkBodyFailure::Interrupted,
            Duration::ZERO,
        )
        .unwrap()
    else {
        panic!("interrupted initialized body must start recovery");
    };
    (state, plan)
}

#[test]
fn rejected_reconnect_operation_or_capability_cannot_mutate_ack_evidence() {
    for stale_operation in [false, true] {
        let (mut state, plan) = recovering_state();
        if stale_operation {
            state
                .reconnect_failed(
                    plan.operation(),
                    ReconnectFailure::Transient,
                    Duration::ZERO,
                )
                .unwrap();
        }
        let mut acks = AckController::new(true, Arc::new(H2XmuxAckSlowProbeLimiter::default()));
        acks.note_delivered(10, Duration::ZERO);
        let before = acks.snapshot();
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_bytes(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME.as_bytes()).unwrap(),
            HeaderValue::from_static("1"),
        );
        headers.insert(
            HeaderName::from_bytes(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME.as_bytes())
                .unwrap(),
            HeaderValue::from_static("10"),
        );
        if stale_operation {
            headers.insert(
                HeaderName::from_bytes(RELIABLE_DOWNLINK_HEADER_NAME.as_bytes()).unwrap(),
                HeaderValue::from_static("1"),
            );
        }
        assert!(
            accept_reconnect(&mut state, &mut acks, plan, &headers, Duration::ZERO).is_err()
        );
        assert_eq!(acks.snapshot(), before);
    }
}

#[tokio::test]
async fn readiness_does_not_deliver_until_synchronous_consume() {
    let transport = Arc::new(TestTransport::default());
    let tasks = Arc::new(TestTasks::default());
    let mut state = DownlinkClient::new();
    let start = state.start_initial(DownlinkCapability::ExactV1).unwrap();
    for (kind, payload) in [
        (DownlinkFrameType::Hello, Vec::new()),
        (DownlinkFrameType::Data, b"data".to_vec()),
    ] {
        state
            .observe_frame(
                start.generation(),
                DownlinkFrame::new(kind, 0, payload).unwrap(),
            )
            .unwrap();
    }
    let mut reader = AsyncReliableDownlinkReader {
        transport: transport.clone(),
        template: DownlinkRequestTemplate::from_request(request()).unwrap(),
        cancellation: XhttpRequestCancellation::single(CancellationToken::new()),
        tasks,
        started: Instant::now(),
        state,
        legacy: None,
        active: None,
        reconnect: None,
        epoch: 1,
        acks: shared_acks(),
        ack_stop: CancellationToken::new(),
        ack_task: None,
        #[cfg(feature = "experimental-h2-async")]
        timing: None,
        retirement: None,
        closed: false,
    };
    for _ in 0..3 {
        reader.ensure_read_ready().await.unwrap();
        assert_eq!(reader.state.delivered_offset(), 0);
        assert_eq!(reader.acks.controller.lock().unwrap().snapshot().target, 0);
    }
    let mut prefix = [0; 2];
    assert_eq!(reader.consume_ready(&mut prefix).unwrap(), Some(2));
    assert_eq!(&prefix, b"da");
    assert_eq!(reader.state.delivered_offset(), 2);
    reader.ensure_read_ready().await.unwrap();
    assert_eq!(reader.state.delivered_offset(), 2);
    let mut tail = [0; 2];
    assert_eq!(reader.read(&mut tail).await.unwrap(), 2);
    assert_eq!(&tail, b"ta");
    assert_eq!(reader.acks.controller.lock().unwrap().snapshot().target, 4);
    let mut unavailable = [0xA5; 1];
    assert_eq!(reader.consume_ready(&mut unavailable).unwrap(), None);
    assert_eq!(unavailable, [0xA5]);
    reader
        .state
        .observe_frame(
            start.generation(),
            DownlinkFrame::new(DownlinkFrameType::Close, 4, Vec::new()).unwrap(),
        )
        .unwrap();
    reader.ensure_read_ready().await.unwrap();
    assert_eq!(reader.consume_ready(&mut unavailable).unwrap(), Some(0));
    reader.close().await.unwrap();
    assert_eq!(transport.opened.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ack_cancel_drops_outstanding_http_and_releases_timer_registration() {
    let mut timer = AckCheckTimer::new(1).unwrap();
    let transport = Arc::new(TestTransport {
        block: true,
        ..TestTransport::default()
    });
    let shared = shared_acks();
    let observer = Arc::new(CheckStarted::default());
    let stop = CancellationToken::new();
    let execution = AckExecution {
        shared: Arc::clone(&shared),
        transport: transport.clone(),
        template: DownlinkRequestTemplate::from_request(request()).unwrap(),
        cancellation: XhttpRequestCancellation::single(stop.clone()),
        timer: timer.handle(),
        observer: Some(observer.clone()),
        #[cfg(feature = "experimental-h2-async")]
        timing: None,
        started: Instant::now(),
    };
    let task = tokio::spawn(async move { execution.run().await });
    tokio::time::timeout(Duration::from_secs(1), observer.entered.notified())
        .await
        .unwrap();
    assert_eq!(timer.snapshot().active, 1);
    shared
        .controller
        .lock()
        .unwrap()
        .note_delivered(1 << 20, Duration::ZERO);
    shared.note_progress();
    tokio::time::timeout(Duration::from_secs(1), transport.entered.notified())
        .await
        .unwrap();
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(transport.opened.load(Ordering::SeqCst), 1);
    assert_eq!(transport.dropped.load(Ordering::SeqCst), 1);
    assert_eq!(timer.snapshot().active, 0);
    timer.shutdown().unwrap();
}

#[tokio::test]
async fn dropping_pending_close_transfers_join_and_one_close_to_same_owner() {
    let transport = Arc::new(TestTransport::default());
    let tasks = Arc::new(TestTasks::default());
    let local = CancellationToken::new();
    let (state, _) = recovering_state();
    let (release, wait) = oneshot::channel();
    let mut reader = AsyncReliableDownlinkReader {
        transport: transport.clone(),
        template: DownlinkRequestTemplate::from_request(request()).unwrap(),
        cancellation: XhttpRequestCancellation::single(local.clone()),
        tasks: tasks.clone(),
        started: Instant::now(),
        state,
        legacy: None,
        active: None,
        reconnect: None,
        epoch: 1,
        acks: shared_acks(),
        ack_stop: CancellationToken::new(),
        ack_task: Some(tokio::spawn(async move {
            let _ = wait.await;
        })),
        #[cfg(feature = "experimental-h2-async")]
        timing: None,
        retirement: None,
        closed: false,
    };
    local.cancel();
    {
        let mut closing = Box::pin(reader.close());
        poll_fn(|context| {
            assert!(closing.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    assert!(reader.closed);
    assert!(reader.ack_stop.is_cancelled());
    assert!(reader.retirement.is_some());
    assert_eq!(transport.opened.load(Ordering::SeqCst), 0);
    drop(reader);
    let retired = tasks.retired.lock().unwrap().pop().unwrap();
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), retired)
        .await
        .unwrap();
    assert!(tasks.retired.lock().unwrap().is_empty());
    assert_eq!(transport.opened.load(Ordering::SeqCst), 1);
    assert_eq!(transport.dropped.load(Ordering::SeqCst), 1);
}
