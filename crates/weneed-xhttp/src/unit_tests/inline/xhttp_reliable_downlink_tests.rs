// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::io::Cursor;

use bytes::Bytes;
use weneed_transport_core::downlink::{
    DownlinkFrame, DownlinkFrameType, RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD,
    RELIABLE_DOWNLINK_PREFACE,
};

use super::*;

#[cfg(feature = "experimental-h2-async")]
struct TimingCapture {
    events: Mutex<Vec<AckTimingEvent>>,
    registered: Option<std::sync::mpsc::SyncSender<()>>,
}
#[cfg(feature = "experimental-h2-async")]
impl AckTimingObserver for TimingCapture {
    fn record(&self, event: AckTimingEvent) {
        let mut events = self.events.lock().unwrap();
        assert!(
            events.len() < 256,
            "bounded producer control recorder overflowed"
        );
        events.push(event);
        drop(events);
        if matches!(event, AckTimingEvent::WaitRegistered(_))
            && let Some(registered) = &self.registered
        {
            let _ = registered.try_send(());
        }
    }
}

#[cfg(feature = "experimental-h2-async")]
struct TerminalClock {
    panic_now: bool,
}
#[cfg(feature = "experimental-h2-async")]
impl DownlinkClock for TerminalClock {
    fn now(&self) -> Duration {
        assert!(!self.panic_now, "controlled caught ACK worker panic");
        Duration::ZERO
    }
    fn wait(&self, _: Duration, _: &H2RequestCancellation) -> bool {
        false
    }
}

#[cfg(feature = "experimental-h2-async")]
fn await_worker_finished(worker: &AckWorker) {
    let deadline = Instant::now() + Duration::from_secs(1);
    while !worker.handle.as_ref().unwrap().is_finished() {
        assert!(Instant::now() < deadline, "bounded ACK worker did not exit");
        thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(feature = "experimental-h2-async")]
#[test]
fn sync_ack_failure_observation_survives_caught_error_and_panic_with_successful_join() {
    use crate::xhttp_ack_observation::enter_sync_ack_observation;
    for panics in [false, true] {
        let capture = Arc::new(TimingCapture {
            events: Mutex::new(Vec::with_capacity(256)),
            registered: None,
        });
        let acks = Arc::new(Mutex::new(AckController::new(
            true,
            Arc::new(H2XmuxAckSlowProbeLimiter::default()),
        )));
        if !panics {
            let poisoned = Arc::clone(&acks);
            assert!(
                thread::spawn(move || {
                    let _guard = poisoned.lock().unwrap();
                    panic!("controlled poisoned ACK controller");
                })
                .join()
                .is_err()
            );
        }
        let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
        let mut worker = {
            let timing: Arc<dyn AckTimingObserver> = capture.clone();
            let _scope = enter_sync_ack_observation(timing);
            AckWorker::spawn(
                acks,
                Arc::new(ScriptedTransport::with_responses([])),
                DownlinkRequestTemplate::from_request(request()).unwrap(),
                H2RequestCancellation::single(CancellationToken::new()),
                Arc::new(TerminalClock { panic_now: panics }),
                &budget,
            )
            .unwrap()
        };
        await_worker_finished(&worker);
        assert!(worker.check().is_err());
        assert!(worker.stop_and_join().is_err());
        assert!(worker.stop_and_join().is_err());
        drop(worker);
        let events = capture.events.lock().unwrap();
        let failures: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                AckTimingEvent::Failed { at, category } => Some((*at, *category)),
                _ => None,
            })
            .collect();
        assert_eq!(failures.len(), 1);
        assert_eq!(
            failures[0].1,
            if panics {
                "sync_worker_caught_panic"
            } else {
                "sync_worker_error"
            }
        );
        let exited = events
            .iter()
            .find_map(|event| match event {
                AckTimingEvent::Exited { at } => Some(*at),
                _ => None,
            })
            .unwrap();
        assert!(failures[0].0 <= exited);
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event,
                    AckTimingEvent::Joined {
                        panicked: false,
                        ..
                    }
                ))
                .count(),
            1
        );
        assert!(budget.try_acquire().is_some());
    }
}

#[cfg(feature = "experimental-h2-async")]
#[test]
fn sync_ack_unexpected_exit_is_observed_but_cooperative_cancel_is_not_failure() {
    use crate::xhttp_ack_observation::enter_sync_ack_observation;
    for cancelled in [false, true] {
        let capture = Arc::new(TimingCapture {
            events: Mutex::new(Vec::with_capacity(256)),
            registered: None,
        });
        let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
        let cancellation = CancellationToken::new();
        if cancelled {
            cancellation.cancel();
        }
        let mut worker = {
            let timing: Arc<dyn AckTimingObserver> = capture.clone();
            let _scope = enter_sync_ack_observation(timing);
            AckWorker::spawn(
                Arc::new(Mutex::new(AckController::new(
                    true,
                    Arc::new(H2XmuxAckSlowProbeLimiter::default()),
                ))),
                Arc::new(ScriptedTransport::with_responses([])),
                DownlinkRequestTemplate::from_request(request()).unwrap(),
                H2RequestCancellation::single(cancellation),
                Arc::new(TerminalClock { panic_now: false }),
                &budget,
            )
            .unwrap()
        };
        await_worker_finished(&worker);
        // Existing check() return semantics remain unchanged for both.
        assert_eq!(
            worker.check().unwrap_err().to_string(),
            "reliable-downlink ACK worker stopped unexpectedly"
        );
        worker.stop_and_join().unwrap();
        drop(worker);
        let events = capture.events.lock().unwrap();
        let failures: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                AckTimingEvent::Failed { category, .. } => Some(*category),
                _ => None,
            })
            .collect();
        assert_eq!(
            failures,
            if cancelled {
                vec![]
            } else {
                vec!["sync_worker_unexpected_exit"]
            }
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(
                    event,
                    AckTimingEvent::Joined {
                        panicked: false,
                        ..
                    }
                ))
                .count(),
            1
        );
        assert!(budget.try_acquire().is_some());
    }
}

#[cfg(feature = "experimental-h2-async")]
#[test]
fn sync_h2_clock_and_worker_observe_real_wait_and_separate_join() {
    use crate::xhttp_ack_observation::enter_sync_ack_observation;
    let (registered, wait) = std::sync::mpsc::sync_channel(1);
    let capture = Arc::new(TimingCapture {
        events: Mutex::new(Vec::with_capacity(256)),
        registered: Some(registered),
    });
    let erased: Arc<dyn AckTimingObserver> = capture.clone();
    let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
    let transport = Arc::new(ScriptedTransport::with_responses([]));
    let mut worker = {
        let _scope = enter_sync_ack_observation(erased);
        AckWorker::spawn(
            Arc::new(Mutex::new(AckController::new(
                true,
                Arc::new(H2XmuxAckSlowProbeLimiter::default()),
            ))),
            transport.clone(),
            DownlinkRequestTemplate::from_request(request()).unwrap(),
            H2RequestCancellation::single(CancellationToken::new()),
            Arc::new(SystemDownlinkClock::new()),
            &budget,
        )
        .unwrap()
    };
    let registration_observed = wait.recv_timeout(Duration::from_secs(1)).is_ok();
    let joined = worker.stop_and_join();
    let events = capture.events.lock().unwrap().clone();
    drop(worker);
    assert!(registration_observed);
    joined.unwrap();
    let registered = events
        .iter()
        .find_map(|event| match event {
            AckTimingEvent::WaitRegistered(wait) => Some(*wait),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        registered.planned.duration_since(registered.registered),
        CANCELLATION_POLL_INTERVAL
    );
    assert_eq!(registered.timer_registration_id, None);
    let exited = events
        .iter()
        .find_map(|event| match event {
            AckTimingEvent::Exited { at } => Some(*at),
            _ => None,
        })
        .unwrap();
    let joined = events
        .iter()
        .find_map(|event| match event {
            AckTimingEvent::Joined {
                at,
                panicked: false,
            } => Some(*at),
            _ => None,
        })
        .unwrap();
    assert!(joined >= exited);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, AckTimingEvent::Failed { .. }))
    );
    assert!(budget.try_acquire().is_some());
    assert!(transport.requests.lock().unwrap().is_empty());
}

#[cfg(all(
    feature = "experimental-h2-async",
    feature = "experimental-h1-async-client"
))]
#[test]
fn sync_h1_and_h2_observers_share_the_exact_clock_registration() {
    let run = crate::xhttp_h1_ack_qualification::H1AckQualification::new(1, 1, 8).unwrap();
    let h1 = run.session(0).unwrap();
    h1.ack_started();
    let h2 = TimingCapture {
        events: Mutex::new(Vec::with_capacity(4)),
        registered: None,
    };
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(!SystemDownlinkClock::new().wait_timing_observed(
        CANCELLATION_POLL_INTERVAL,
        &H2RequestCancellation::single(cancelled),
        Some(&h2),
        Some(&h1)
    ));
    let h1 = h1.latest_wait().unwrap();
    let events = h2.events.lock().unwrap();
    let AckTimingEvent::WaitRegistered(h2) = events[0] else {
        panic!("real clock registration");
    };
    assert_eq!((h1.registered, h1.planned), (h2.registered, h2.planned));
    assert_eq!(h2.timer_registration_id, None);
}

#[test]
fn ack_worker_stack_keeps_real_h2_transport_headroom_bounded() {
    assert_eq!(ACK_WORKER_STACK_BYTES, 512 * 1024);
}

#[derive(Default)]
struct FakeClock {
    now: Mutex<Duration>,
}

impl DownlinkClock for FakeClock {
    fn now(&self) -> Duration {
        *self.now.lock().unwrap()
    }

    fn wait(&self, duration: Duration, _cancellation: &H2RequestCancellation) -> bool {
        let mut now = self.now.lock().unwrap();
        *now = now.saturating_add(duration);
        true
    }
}

struct ReadyResponse {
    response: Option<Result<DownlinkHttpResponse, DownlinkOpenError>>,
}

struct ObservedAckClock {
    system: SystemDownlinkClock,
    entered: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl DownlinkClock for ObservedAckClock {
    fn now(&self) -> Duration {
        self.system.now()
    }

    fn wait(&self, duration: Duration, cancellation: &H2RequestCancellation) -> bool {
        if let Some(entered) = self.entered.lock().unwrap().take() {
            let _ = entered.send(());
        }
        self.system.wait(duration, cancellation)
    }
}

#[test]
fn ack_owned_stop_wait_boundaries_preserve_join_and_normal_deadline() {
    // The wire/control controller and AckWorker are the real product ones;
    // no ACK payload is pending, so this isolates the worker's idle wait.
    for repeat in 0..3 {
        for delay_ms in [0, 5, 10] {
            let (entered, ready) = std::sync::mpsc::channel();
            let clock = Arc::new(ObservedAckClock {
                system: SystemDownlinkClock::new(),
                entered: Mutex::new(Some(entered)),
            });
            let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
            let acks = Arc::new(Mutex::new(AckController::new(
                true,
                Arc::new(H2XmuxAckSlowProbeLimiter::default()),
            )));
            let transport = Arc::new(ScriptedTransport::with_responses([]));
            let mut worker = AckWorker::spawn(
                acks,
                transport.clone(),
                DownlinkRequestTemplate::from_request(request()).unwrap(),
                H2RequestCancellation::single(CancellationToken::new()),
                clock,
                &budget,
            )
            .unwrap();
            assert!(budget.try_acquire().is_none());
            ready.recv_timeout(Duration::from_secs(1)).unwrap();
            thread::sleep(Duration::from_millis(delay_ms));
            let began = Instant::now();
            worker.stop_and_join().unwrap();
            let elapsed = began.elapsed();
            assert!(worker.handle.is_none());
            assert!(worker.stop.is_cancelled());
            assert!(transport.requests.lock().unwrap().is_empty());
            drop(worker);
            assert!(budget.try_acquire().is_some());
            eprintln!(
                "H1_ACK_WAIT_CONTROL repeat={repeat} delay_ms={delay_ms} stop_join_us={} handle_remaining=0 permit_reclaimed=true",
                elapsed.as_micros()
            );
        }
        let clock = SystemDownlinkClock::new();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(!clock.wait(
            CANCELLATION_POLL_INTERVAL,
            &H2RequestCancellation::single(cancelled)
        ));
        let started = Instant::now();
        assert!(clock.wait(
            CANCELLATION_POLL_INTERVAL,
            &H2RequestCancellation::single(CancellationToken::new())
        ));
        assert!(started.elapsed() >= CANCELLATION_POLL_INTERVAL);
        eprintln!(
            "H1_ACK_WAIT_DEADLINE repeat={repeat} requested_us={} elapsed_us={} precancel=false_result",
            CANCELLATION_POLL_INTERVAL.as_micros(),
            started.elapsed().as_micros()
        );
    }
}

#[test]
fn ack_wait_unpark_without_cancellation_preserves_absolute_deadline() {
    for repeat in 0..3 {
        let clock = SystemDownlinkClock::new();
        let cancellation = H2RequestCancellation::single(CancellationToken::new());
        thread::current().unpark();
        let started = Instant::now();
        assert!(clock.wait(CANCELLATION_POLL_INTERVAL, &cancellation));
        assert!(started.elapsed() >= CANCELLATION_POLL_INTERVAL);
        eprintln!(
            "H1_ACK_UNPARK_CONTROL repeat={repeat} mode=stored requested_us=20000 elapsed_us={} cancelled=false",
            started.elapsed().as_micros()
        );

        thread::scope(|scope| {
            let waiting = thread::current();
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(0);
            let helper = scope.spawn(move || {
                ready_tx.send(()).unwrap();
                thread::sleep(Duration::from_millis(5));
                let at = Instant::now();
                waiting.unpark();
                at
            });
            ready_rx.recv_timeout(Duration::from_secs(1)).unwrap();
            let started = Instant::now();
            assert!(clock.wait(CANCELLATION_POLL_INTERVAL, &cancellation));
            let finished = Instant::now();
            let unparked = helper.join().unwrap();
            assert!(finished.duration_since(started) >= CANCELLATION_POLL_INTERVAL);
            // Scheduling can move the extra wake; preserve the observed
            // ordering instead of using a fragile 5ms timing assertion.
            eprintln!(
                "H1_ACK_UNPARK_CONTROL repeat={repeat} mode=delayed requested_us=20000 elapsed_us={} wake_after_start_us={:?} wake_before_return={} helper_joined=true",
                finished.duration_since(started).as_micros(),
                unparked
                    .checked_duration_since(started)
                    .map(|value| value.as_micros()),
                unparked < finished
            );
        });
    }
}

impl PendingDownlinkResponse for ReadyResponse {
    fn wait(mut self: Box<Self>) -> Result<DownlinkHttpResponse, DownlinkOpenError> {
        self.response
            .take()
            .unwrap_or(Err(DownlinkOpenError::LocalConstruction))
    }

    fn try_wait(&mut self) -> Result<Option<DownlinkHttpResponse>, DownlinkOpenError> {
        self.response
            .take()
            .unwrap_or(Err(DownlinkOpenError::LocalConstruction))
            .map(Some)
    }
}

struct NeverReadyResponse;

impl PendingDownlinkResponse for NeverReadyResponse {
    fn wait(self: Box<Self>) -> Result<DownlinkHttpResponse, DownlinkOpenError> {
        Err(DownlinkOpenError::TimedOut)
    }

    fn try_wait(&mut self) -> Result<Option<DownlinkHttpResponse>, DownlinkOpenError> {
        Ok(None)
    }
}

#[derive(Default)]
struct PendingTransport {
    requests: Mutex<usize>,
}

impl DownlinkHttpTransport for PendingTransport {
    fn stage(
        &self,
        _requirement: PacketParent,
        _request: Request<()>,
        _header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
        *self.requests.lock().unwrap() += 1;
        Ok(Box::new(NeverReadyResponse))
    }
}

struct BlockingStageTransport {
    entered: std::sync::mpsc::SyncSender<()>,
    release: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl DownlinkHttpTransport for BlockingStageTransport {
    fn stage(
        &self,
        _requirement: PacketParent,
        _request: Request<()>,
        _header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
        self.entered
            .send(())
            .map_err(|_| DownlinkOpenError::LocalConstruction)?;
        self.release
            .lock()
            .map_err(|_| DownlinkOpenError::LocalConstruction)?
            .recv()
            .map_err(|_| DownlinkOpenError::LocalConstruction)?;
        Ok(Box::new(NeverReadyResponse))
    }
}

#[derive(Default)]
struct ScriptedTransport {
    responses: Mutex<VecDeque<Result<DownlinkHttpResponse, DownlinkOpenError>>>,
    requests: Mutex<Vec<Request<()>>>,
}

impl ScriptedTransport {
    fn with_responses(
        responses: impl IntoIterator<Item = Result<DownlinkHttpResponse, DownlinkOpenError>>,
    ) -> Self {
        Self {
            responses: Mutex::new(responses.into_iter().collect()),
            requests: Mutex::new(Vec::new()),
        }
    }
}

impl DownlinkHttpTransport for ScriptedTransport {
    fn stage(
        &self,
        _requirement: PacketParent,
        request: Request<()>,
        _header_timeout: Duration,
    ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
        self.requests.lock().unwrap().push(request);
        let response = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Err(DownlinkOpenError::ConnectionLost));
        Ok(Box::new(ReadyResponse {
            response: Some(response),
        }))
    }
}

fn response(status: u16, reliable: bool, body: Vec<u8>) -> DownlinkHttpResponse {
    let mut headers = HeaderMap::new();
    if reliable {
        headers.insert(
            protocol_header(RELIABLE_DOWNLINK_HEADER_NAME).unwrap(),
            HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
        );
    }
    DownlinkHttpResponse {
        status,
        headers,
        body: Box::new(Cursor::new(body)),
        #[cfg(feature = "experimental-h3")]
        control_completion: None,
    }
}

fn reliable_h2_response() -> http::Response<()> {
    http::Response::builder()
        .status(200)
        .header(
            RELIABLE_DOWNLINK_HEADER_NAME,
            RELIABLE_DOWNLINK_HEADER_VALUE,
        )
        .body(())
        .unwrap()
}

fn framed(frames: impl IntoIterator<Item = DownlinkFrame>) -> Vec<u8> {
    let mut output = RELIABLE_DOWNLINK_PREFACE.to_vec();
    for frame in frames {
        output.extend_from_slice(&frame.encode().unwrap());
    }
    output
}

fn frame(kind: DownlinkFrameType, value: u64, payload: impl Into<Vec<u8>>) -> DownlinkFrame {
    DownlinkFrame::new(kind, value, payload.into()).unwrap()
}

fn request() -> Request<()> {
    Request::builder()
        .method(Method::GET)
        .uri("https://example.com/download/session")
        .header("x-session", "session")
        .body(())
        .unwrap()
}

fn ack_evidence(applied: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME).unwrap(),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME).unwrap(),
        HeaderValue::from_str(applied).unwrap(),
    );
    headers
}

fn ack_response(status: u16, headers: HeaderMap) -> DownlinkHttpResponse {
    DownlinkHttpResponse {
        status,
        headers,
        body: Box::new(Cursor::new(Vec::new())),
        #[cfg(feature = "experimental-h3")]
        control_completion: None,
    }
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn actual_ack_worker_registration_race_cancels_its_original_stop_token() {
    use crate::xhttp_h1_ack_qualification::H1AckQualification;

    for _repeat in 0..3 {
        let run = H1AckQualification::new(1, 150, 64).unwrap();
        let observation = run.session(0).unwrap();
        let controller = Arc::new(Mutex::new(ack_controller(true)));
        let transport = Arc::new(ScriptedTransport::with_responses([]));
        let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
        let (stop_sender, stop_receiver) =
            std::sync::mpsc::sync_channel::<CancellationToken>(1);
        let registered_controller = Arc::clone(&controller);
        observation.on_next_registration(move || {
            // Make a POST eligible at the precise registered-before-await seam.
            registered_controller
                .lock()
                .unwrap()
                .note_delivered(1 << 20, Duration::ZERO);
            stop_receiver
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .cancel();
        });
        let _scope = observation.enter_sync_scope();
        let mut worker = AckWorker::spawn(
            Arc::clone(&controller),
            transport.clone(),
            DownlinkRequestTemplate::from_request(request()).unwrap(),
            H2RequestCancellation::single(CancellationToken::new()),
            Arc::new(SystemDownlinkClock::new()),
            &budget,
        )
        .unwrap();
        // This is the real worker's token, not a parallel test-only flag.
        stop_sender.send(worker.stop.clone()).unwrap();
        let (done, completed) = std::sync::mpsc::channel();
        let fallback_stop = worker.stop.clone();
        let watchdog = std::thread::spawn(move || {
            if completed.recv_timeout(Duration::from_secs(1)).is_err() {
                fallback_stop.cancel();
                true
            } else {
                false
            }
        });
        worker.handle.take().unwrap().join().unwrap();
        let _ = done.send(());
        assert!(!watchdog.join().unwrap());
        assert!(worker.stop.is_cancelled());
        assert!(transport.requests.lock().unwrap().is_empty());
        assert_eq!(controller.lock().unwrap().fast_attempts, 0);
        assert_eq!(observation.snapshot().waits_registered, 1);
        assert!(!observation.snapshot().ack_alive);
        drop(worker);
        assert!(budget.try_acquire().is_some());
    }
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn actual_ack_worker_precancel_rejects_due_controller_work_before_any_wait() {
    use crate::xhttp_h1_ack_qualification::H1AckQualification;

    for _repeat in 0..3 {
        let run = H1AckQualification::new(1, 150, 64).unwrap();
        let observation = run.session(0).unwrap();
        let controller = Arc::new(Mutex::new(ack_controller(true)));
        controller
            .lock()
            .unwrap()
            .note_delivered(1 << 20, Duration::ZERO);
        let transport = Arc::new(ScriptedTransport::with_responses([]));
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
        let _scope = observation.enter_sync_scope();
        let mut worker = AckWorker::spawn(
            Arc::clone(&controller),
            transport.clone(),
            DownlinkRequestTemplate::from_request(request()).unwrap(),
            H2RequestCancellation::single(cancellation),
            Arc::new(SystemDownlinkClock::new()),
            &budget,
        )
        .unwrap();
        // A bounded event-driven watchdog stops only this owned worker if its
        // preflight guard regresses. The normal path wakes and joins it promptly.
        let (done, completed) = std::sync::mpsc::channel();
        let stop = worker.stop.clone();
        let watchdog = std::thread::spawn(move || {
            if completed.recv_timeout(Duration::from_secs(1)).is_err() {
                stop.cancel();
                true
            } else {
                false
            }
        });
        worker.handle.take().unwrap().join().unwrap();
        let _ = done.send(());
        assert!(!watchdog.join().unwrap());
        assert!(transport.requests.lock().unwrap().is_empty());
        assert_eq!(controller.lock().unwrap().fast_attempts, 0);
        assert_eq!(observation.snapshot().waits_registered, 0);
        assert!(!observation.snapshot().ack_alive);
        drop(worker);
        assert!(budget.try_acquire().is_some());
    }
}

fn ack_controller(echo: bool) -> AckController {
    AckController::new(echo, Arc::new(H2XmuxAckSlowProbeLimiter::default()))
}

fn open_fake(transport: Arc<ScriptedTransport>) -> ReliableDownlinkReader {
    ReliableDownlinkReader::open_inner(
        transport,
        request(),
        H2RequestCancellation::single(CancellationToken::new()),
        Arc::new(FakeClock::default()),
        false,
    )
    .unwrap()
}

#[test]
fn missing_initial_capability_preserves_legacy_raw_stream() {
    let transport = Arc::new(ScriptedTransport::with_responses([Ok(response(
        200,
        false,
        b"legacy".to_vec(),
    ))]));
    let mut reader = open_fake(transport);
    let mut output = Vec::new();
    reader.read_to_end(&mut output).unwrap();
    assert_eq!(output, b"legacy");
}

#[cfg(feature = "experimental-h3")]
#[test]
fn finite_control_close_reports_completion_failure_without_changing_local_result() {
    struct ObservedControlTransport {
        scripted: ScriptedTransport,
        diagnostics: Arc<Mutex<H3ControlResponseDiagnostics>>,
    }

    impl DownlinkHttpTransport for ObservedControlTransport {
        fn stage(
            &self,
            requirement: PacketParent,
            request: Request<()>,
            timeout: Duration,
        ) -> Result<Box<dyn PendingDownlinkResponse>, DownlinkOpenError> {
            observe_h3_control_stage(&self.diagnostics, h3_control_request(&request), || {
                let response = self.scripted.stage(requirement, request, timeout)?.wait()?;
                Ok(H3ReadyDownlinkResponse {
                    response: Some(response),
                })
            })
        }
    }

    for (failure, expected) in [
        (DownlinkOpenError::TimedOut, io::ErrorKind::TimedOut),
        (
            DownlinkOpenError::Cancelled,
            io::ErrorKind::ConnectionAborted,
        ),
    ] {
        let mut close_response = response(200, true, Vec::new());
        close_response.control_completion = Some(ControlResponseCompletion::failure(
            failure,
            "controlled finite HTTP completion failure",
        ));
        let diagnostics = Arc::new(Mutex::new(H3ControlResponseDiagnostics::default()));
        let transport = Arc::new(ObservedControlTransport {
            scripted: ScriptedTransport::with_responses([
                Ok(response(200, true, Vec::new())),
                Ok(close_response),
            ]),
            diagnostics: Arc::clone(&diagnostics),
        });
        let inner = ReliableDownlinkReader::open_inner(
            transport,
            request(),
            H2RequestCancellation::single(CancellationToken::new()),
            Arc::new(FakeClock::default()),
            false,
        )
        .unwrap();
        let mut reader = H3ReliableDownlinkReader {
            inner: Some(inner),
            pool: None,
            _xmux_lifetime: None,
            context: None,
            control_diagnostics: diagnostics,
        };
        reader.close().unwrap();
        let report = reader.control_response_diagnostics().close.unwrap();
        assert_eq!(report.http_status, Some(200));
        assert_eq!(report.completion, Err(expected));
        assert_eq!(
            report.error_detail.as_deref(),
            Some("controlled finite HTTP completion failure"),
        );
    }
}

#[test]
fn cancelled_reader_is_terminal_for_read_exact_callers() {
    let transport = Arc::new(ScriptedTransport::with_responses([Ok(response(
        200,
        true,
        framed([frame(DownlinkFrameType::Hello, 0, [])]),
    ))]));
    let cancellation = CancellationToken::new();
    let mut reader = ReliableDownlinkReader::open_inner(
        transport,
        request(),
        H2RequestCancellation::single(cancellation.clone()),
        Arc::new(FakeClock::default()),
        false,
    )
    .unwrap();
    cancellation.cancel();

    let error = reader.read_exact(&mut [0_u8; 1]).unwrap_err();

    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
}

#[test]
fn h1_logical_cancellation_preserves_only_bounded_close_authority() {
    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    let initial = template.initial().unwrap();
    let close = template.close(0).unwrap();

    let endpoint = CancellationToken::new();
    let request_cancellation = CancellationToken::new();
    let local = CancellationToken::new();
    let h1 = H1DownlinkReadContext::new(
        endpoint.clone(),
        request_cancellation.clone(),
        local.clone(),
        Duration::from_secs(1),
        Instant::now() + Duration::from_secs(1),
    );
    local.cancel();
    assert!(h1.cancellation_for(&initial).is_cancelled());
    assert!(!h1.cancellation_for(&close).is_cancelled());
    request_cancellation.cancel();
    assert!(h1.cancellation_for(&close).is_cancelled());
}

#[test]
fn ack_evidence_grammar_is_exact_and_canonical() {
    let valid = ack_evidence("7");
    assert!(ack_echo_capability(&valid));
    assert_eq!(applied_ack(&valid), Ok(Some(7)));

    for raw in ["", "07", "+7", " 7", "18446744073709551616"] {
        let mut headers = valid.clone();
        headers.insert(
            protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME).unwrap(),
            HeaderValue::from_str(raw).unwrap(),
        );
        assert_eq!(applied_ack(&headers), Err(()), "raw={raw:?}");
    }

    let mut duplicate_echo = valid.clone();
    duplicate_echo.append(
        protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME).unwrap(),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    assert!(!ack_echo_capability(&duplicate_echo));
    let mut duplicate_applied = valid;
    duplicate_applied.append(
        protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME).unwrap(),
        HeaderValue::from_static("7"),
    );
    assert_eq!(applied_ack(&duplicate_applied), Err(()));
}

#[test]
fn echo_mode_rejects_missing_stale_future_and_malformed_confirmations() {
    let mut controller = ack_controller(true);
    controller.note_delivered(10, Duration::ZERO);

    controller.confirm_response(5, &HeaderMap::new());
    controller.confirm_response(5, &ack_evidence("4"));
    controller.confirm_response(5, &ack_evidence("11"));
    let mut malformed = ack_evidence("5");
    malformed.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_APPLIED_HEADER_NAME).unwrap(),
        HeaderValue::from_static("05"),
    );
    controller.confirm_response(5, &malformed);
    assert_eq!(controller.acknowledged, 0);

    controller.confirm_response(5, &ack_evidence("7"));
    assert_eq!(controller.acknowledged, 7);
    controller.confirm_response(8, &ack_evidence("7"));
    assert_eq!(controller.acknowledged, 7);
    controller.confirm_response(8, &ack_evidence("10"));
    assert_eq!(controller.acknowledged, 10);
}

#[test]
fn legacy_ack_mode_and_resume_generation_have_explicit_contracts() {
    let mut legacy = ack_controller(false);
    legacy.note_delivered(8, Duration::ZERO);
    legacy.confirm_response(5, &HeaderMap::new());
    assert_eq!(legacy.acknowledged, 5);

    let mut strict = ack_controller(true);
    strict.note_delivered(8, Duration::ZERO);
    strict
        .resume_succeeded(5, &HeaderMap::new(), Duration::from_secs(1))
        .unwrap();
    assert_eq!(strict.generation, 2);
    assert_eq!(strict.acknowledged, 0);
    assert_eq!(strict.pending_since, Some(Duration::from_secs(1)));
    strict
        .resume_succeeded(5, &ack_evidence("6"), Duration::from_secs(2))
        .unwrap();
    assert_eq!(strict.generation, 3);
    assert_eq!(strict.acknowledged, 6);
}

#[test]
fn strict_ack_outbox_has_three_fast_attempts_then_a_slow_probe() {
    let applied = ACK_FLUSH_BYTES.to_string();
    let transport = ScriptedTransport::with_responses([
        Ok(ack_response(200, HeaderMap::new())),
        Ok(ack_response(200, HeaderMap::new())),
        Ok(ack_response(200, HeaderMap::new())),
        Ok(ack_response(200, ack_evidence(&applied))),
    ]);
    let mut controller = ack_controller(true);
    controller.note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);

    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            Duration::ZERO,
        )
        .unwrap();
    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            Duration::ZERO,
        )
        .unwrap();
    assert_eq!(transport.requests.lock().unwrap().len(), 1);
    assert_eq!(controller.next_attempt, Some(ACK_INITIAL_BACKOFF));

    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            ACK_INITIAL_BACKOFF
                .checked_sub(Duration::from_millis(1))
                .unwrap(),
        )
        .unwrap();
    assert_eq!(transport.requests.lock().unwrap().len(), 1);
    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            ACK_INITIAL_BACKOFF,
        )
        .unwrap();
    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            ACK_INITIAL_BACKOFF,
        )
        .unwrap();

    let third_at = ACK_INITIAL_BACKOFF + Duration::from_millis(500);
    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            third_at,
        )
        .unwrap();
    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            third_at,
        )
        .unwrap();
    assert!(controller.parked);
    assert_eq!(controller.next_attempt, Some(third_at + ACK_SLOW_INITIAL));
    assert_eq!(transport.requests.lock().unwrap().len(), 3);

    let slow_at = third_at + ACK_SLOW_INITIAL;
    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            slow_at.checked_sub(Duration::from_millis(1)).unwrap(),
        )
        .unwrap();
    assert_eq!(transport.requests.lock().unwrap().len(), 3);
    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            slow_at,
        )
        .unwrap();
    controller
        .poll(
            &transport,
            &DownlinkRequestTemplate::from_request(request()).unwrap(),
            slow_at,
        )
        .unwrap();

    assert_eq!(transport.requests.lock().unwrap().len(), 4);
    assert_eq!(controller.acknowledged, ACK_FLUSH_BYTES);
    assert!(!controller.parked);
    assert!(controller.inflight.is_none());
}

#[test]
fn strict_ack_hard_status_waits_for_a_new_generation() {
    let applied = ACK_FLUSH_BYTES.to_string();
    let transport = ScriptedTransport::with_responses([
        Ok(ack_response(400, HeaderMap::new())),
        Ok(ack_response(204, ack_evidence(&applied))),
    ]);
    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    let mut controller = ack_controller(true);
    controller.note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);

    controller
        .poll(&transport, &template, Duration::ZERO)
        .unwrap();
    controller
        .poll(&transport, &template, Duration::ZERO)
        .unwrap();
    assert_eq!(controller.terminal_generation, Some(1));
    controller
        .poll(&transport, &template, Duration::from_mins(1))
        .unwrap();
    assert_eq!(transport.requests.lock().unwrap().len(), 1);

    controller
        .resume_succeeded(0, &HeaderMap::new(), Duration::from_secs(61))
        .unwrap();
    assert_eq!(controller.generation, 2);
    assert_eq!(controller.terminal_generation, None);
    controller
        .poll(&transport, &template, Duration::from_secs(61))
        .unwrap();
    controller
        .poll(&transport, &template, Duration::from_secs(61))
        .unwrap();
    assert_eq!(transport.requests.lock().unwrap().len(), 2);
    assert_eq!(controller.acknowledged, ACK_FLUSH_BYTES);
}

#[test]
fn ack_outbox_keeps_exactly_one_request_in_flight() {
    let transport = PendingTransport::default();
    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    let mut controller = ack_controller(true);
    controller.note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);

    controller
        .poll(&transport, &template, Duration::ZERO)
        .unwrap();
    for second in 1..=60 {
        controller
            .poll(&transport, &template, Duration::from_secs(second))
            .unwrap();
    }

    assert_eq!(*transport.requests.lock().unwrap(), 1);
    assert!(controller.inflight.is_some());
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn async_ack_completion_waits_for_original_poll_and_keeps_requested_offset() {
    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    let mut controller = ack_controller(true);
    controller.note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);
    let (request, completion) = controller
        .prepare_poll(&template, Duration::ZERO)
        .unwrap()
        .unwrap()
        .into_async_request();
    assert_eq!(
        request.headers()[RELIABLE_DOWNLINK_ACK_HEADER_NAME],
        ACK_FLUSH_BYTES.to_string()
    );

    controller.note_delivered(ACK_FLUSH_BYTES + 3, Duration::from_millis(10));
    assert!(
        controller
            .prepare_poll(&template, Duration::from_millis(10))
            .unwrap()
            .is_none()
    );
    controller
        .finish_stage(
            completion.finish(Ok((200, ack_evidence(&ACK_FLUSH_BYTES.to_string()))), None),
            Duration::from_millis(15),
        )
        .unwrap();
    let completed = controller.snapshot();
    assert_eq!(completed.acknowledged, 0);
    assert_eq!(completed.target, ACK_FLUSH_BYTES + 3);
    assert!(completed.inflight);
    assert!(!completed.staging);

    // HTTP completion at 15ms does not manufacture a controller check.
    // Consuming it at the original 20ms check starts the remaining small
    // delivery's unchanged 100ms aggregation delay at that check.
    assert!(
        controller
            .prepare_poll(&template, Duration::from_millis(20))
            .unwrap()
            .is_none()
    );
    assert_eq!(controller.snapshot().acknowledged, ACK_FLUSH_BYTES);
    assert!(
        controller
            .prepare_poll(&template, Duration::from_millis(119))
            .unwrap()
            .is_none()
    );
    let (request, _) = controller
        .prepare_poll(&template, Duration::from_millis(120))
        .unwrap()
        .unwrap()
        .into_async_request();
    assert_eq!(
        request.headers()[RELIABLE_DOWNLINK_ACK_HEADER_NAME],
        (ACK_FLUSH_BYTES + 3).to_string()
    );
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn async_ack_ready_body_owner_is_retained_until_consumed_or_retired() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Owner(Arc<AtomicUsize>);

    impl Drop for Owner {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    for retirement in [
        "poll",
        "close_ready",
        "close_staged",
        "resume_staged",
        "drop_result",
    ] {
        let mut controller = ack_controller(true);
        controller.note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);
        let (_, completion) = controller
            .prepare_poll(&template, Duration::ZERO)
            .unwrap()
            .unwrap()
            .into_async_request();
        let dropped = Arc::new(AtomicUsize::new(0));
        let result = completion.finish(
            Ok((200, ack_evidence(&ACK_FLUSH_BYTES.to_string()))),
            Some(Box::new(Owner(Arc::clone(&dropped)))),
        );
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        match retirement {
            "close_staged" => controller.close(),
            "resume_staged" => controller
                .resume_succeeded(0, &HeaderMap::new(), Duration::from_millis(10))
                .unwrap(),
            "drop_result" => {
                drop(result);
                assert_eq!(dropped.load(Ordering::SeqCst), 1);
                continue;
            }
            _ => {}
        }
        controller.finish_stage(result, Duration::ZERO).unwrap();
        match retirement {
            "poll" => {
                assert_eq!(dropped.load(Ordering::SeqCst), 0);
                assert_eq!(controller.acknowledged, 0);
                assert!(
                    controller
                        .prepare_poll(&template, Duration::from_millis(20))
                        .unwrap()
                        .is_none()
                );
                assert_eq!(controller.acknowledged, ACK_FLUSH_BYTES);
            }
            "close_ready" => {
                assert_eq!(dropped.load(Ordering::SeqCst), 0);
                controller.close();
                assert_eq!(controller.acknowledged, 0);
            }
            _ => assert_eq!(controller.acknowledged, 0),
        }
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
    }
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn async_ack_ready_response_uses_identical_status_evidence_and_retry_decisions() {
    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    for (status, headers) in [
        (200, ack_evidence(&ACK_FLUSH_BYTES.to_string())),
        (204, ack_evidence(&ACK_FLUSH_BYTES.to_string())),
        (200, HeaderMap::new()),
        (200, ack_evidence("01")),
        (400, HeaderMap::new()),
        (429, HeaderMap::new()),
        (500, HeaderMap::new()),
    ] {
        for echo in [false, true] {
            let transport =
                ScriptedTransport::with_responses([Ok(ack_response(status, headers.clone()))]);
            let mut sync_controller = ack_controller(echo);
            let mut async_controller = ack_controller(echo);
            for controller in [&mut sync_controller, &mut async_controller] {
                controller.note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);
            }
            sync_controller
                .poll(&transport, &template, Duration::ZERO)
                .unwrap();
            let (_, completion) = async_controller
                .prepare_poll(&template, Duration::ZERO)
                .unwrap()
                .unwrap()
                .into_async_request();
            async_controller
                .finish_stage(
                    completion.finish(Ok((status, headers.clone())), None),
                    Duration::ZERO,
                )
                .unwrap();
            assert_eq!(sync_controller.snapshot(), async_controller.snapshot());
            for now in [20, 100, 269] {
                let now = Duration::from_millis(now);
                assert!(
                    sync_controller
                        .prepare_poll(&template, now)
                        .unwrap()
                        .is_none()
                );
                assert!(
                    async_controller
                        .prepare_poll(&template, now)
                        .unwrap()
                        .is_none()
                );
                assert_eq!(sync_controller.snapshot(), async_controller.snapshot());
            }
        }
    }
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn async_ack_resume_rejects_old_completion_without_clearing_new_stage() {
    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    let mut controller = ack_controller(true);
    controller.note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);
    let (_, old_completion) = controller
        .prepare_poll(&template, Duration::ZERO)
        .unwrap()
        .unwrap()
        .into_async_request();
    controller
        .resume_succeeded(0, &HeaderMap::new(), Duration::from_millis(10))
        .unwrap();
    let (_, new_completion) = controller
        .prepare_poll(&template, Duration::from_millis(10))
        .unwrap()
        .unwrap()
        .into_async_request();
    let new_stage = controller.snapshot();
    controller
        .finish_stage(
            old_completion.finish(Ok((200, ack_evidence(&ACK_FLUSH_BYTES.to_string()))), None),
            Duration::from_millis(15),
        )
        .unwrap();
    assert_eq!(controller.snapshot(), new_stage);
    controller
        .finish_stage(
            new_completion.finish(Ok((204, ack_evidence(&ACK_FLUSH_BYTES.to_string()))), None),
            Duration::from_millis(16),
        )
        .unwrap();
    assert_eq!(controller.snapshot().acknowledged, 0);
    assert!(
        controller
            .prepare_poll(&template, Duration::from_millis(20))
            .unwrap()
            .is_none()
    );
    assert_eq!(controller.snapshot().acknowledged, ACK_FLUSH_BYTES);
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn async_ack_close_rejects_late_completion_and_releases_shared_slow_permit() {
    let limiter = Arc::new(H2XmuxAckSlowProbeLimiter::new(1, Duration::ZERO));
    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    let mut first = AckController::new(true, Arc::clone(&limiter));
    let mut second = AckController::new(true, limiter);
    for controller in [&mut first, &mut second] {
        controller.note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);
        controller.parked = true;
        controller.next_attempt = Some(Duration::ZERO);
    }
    let (_, completion) = first
        .prepare_poll(&template, Duration::ZERO)
        .unwrap()
        .unwrap()
        .into_async_request();
    assert!(
        second
            .prepare_poll(&template, Duration::ZERO)
            .unwrap()
            .is_none()
    );
    first.close();
    assert!(
        second
            .prepare_poll(&template, Duration::ZERO)
            .unwrap()
            .is_none()
    );
    first
        .finish_stage(
            completion.finish(Ok((200, ack_evidence(&ACK_FLUSH_BYTES.to_string()))), None),
            Duration::from_millis(10),
        )
        .unwrap();
    assert_eq!(first.snapshot().acknowledged, 0);
    assert!(!first.snapshot().inflight);
    assert!(
        first
            .prepare_poll(&template, Duration::from_mins(1))
            .unwrap()
            .is_none()
    );
    let (_, completion) = second
        .prepare_poll(&template, Duration::from_millis(10))
        .unwrap()
        .unwrap()
        .into_async_request();
    drop(completion);
}

#[test]
fn ack_staging_runs_outside_controller_lock_and_drops_stale_completion() {
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(0);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
    let transport = Arc::new(BlockingStageTransport {
        entered: entered_tx,
        release: Mutex::new(release_rx),
    });
    let acks = Arc::new(Mutex::new(ack_controller(true)));
    acks.lock()
        .unwrap()
        .note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);
    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    let worker_acks = Arc::clone(&acks);
    let worker_transport = Arc::clone(&transport);
    let worker = thread::spawn(move || {
        poll_ack_controller(&worker_acks, &*worker_transport, &template, Duration::ZERO)
    });

    entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let lock_was_available = match acks.try_lock() {
        Ok(mut controller) => {
            assert!(controller.staging.is_some());
            controller
                .resume_succeeded(0, &HeaderMap::new(), Duration::from_secs(1))
                .unwrap();
            true
        }
        Err(_) => false,
    };
    release_tx.send(()).unwrap();
    worker.join().unwrap().unwrap();

    assert!(
        lock_was_available,
        "blocking ACK transport staging held the controller lock"
    );
    let controller = acks.lock().unwrap();
    assert_eq!(controller.generation, 2);
    assert!(controller.staging.is_none());
    assert!(controller.inflight.is_none());
}

#[test]
fn parked_ack_controllers_share_the_xmux_slow_probe_permit() {
    let limiter = Arc::new(H2XmuxAckSlowProbeLimiter::new(1, Duration::ZERO));
    let template = DownlinkRequestTemplate::from_request(request()).unwrap();
    let first_transport = PendingTransport::default();
    let second_transport = PendingTransport::default();
    let mut first = AckController::new(true, Arc::clone(&limiter));
    let mut second = AckController::new(true, limiter);
    for controller in [&mut first, &mut second] {
        controller.note_delivered(ACK_FLUSH_BYTES, Duration::ZERO);
        controller.parked = true;
        controller.next_attempt = Some(Duration::ZERO);
    }

    first
        .poll(&first_transport, &template, Duration::ZERO)
        .unwrap();
    second
        .poll(&second_transport, &template, Duration::ZERO)
        .unwrap();
    assert_eq!(*first_transport.requests.lock().unwrap(), 1);
    assert_eq!(*second_transport.requests.lock().unwrap(), 0);

    first.inflight = None;
    second
        .poll(&second_transport, &template, Duration::ZERO)
        .unwrap();
    assert_eq!(*second_transport.requests.lock().unwrap(), 1);
}

#[test]
fn owned_ack_worker_flushes_a_small_delivery_without_another_read() {
    let body = framed([
        frame(DownlinkFrameType::Hello, 0, []),
        frame(DownlinkFrameType::Data, 0, b"abc".to_vec()),
    ]);
    let mut initial = response(200, true, body);
    initial.headers.insert(
        protocol_header(RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME).unwrap(),
        HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
    );
    let transport = Arc::new(ScriptedTransport::with_responses([
        Ok(initial),
        Ok(ack_response(200, ack_evidence("3"))),
    ]));
    let cancellation = CancellationToken::new();
    let mut reader = ReliableDownlinkReader::open(
        Arc::clone(&transport) as Arc<dyn DownlinkHttpTransport>,
        request(),
        H2RequestCancellation::single(cancellation.clone()),
        Arc::new(SystemDownlinkClock::new()),
    )
    .unwrap();

    let mut payload = [0; 3];
    reader.read_exact(&mut payload).unwrap();
    assert_eq!(&payload, b"abc");
    let deadline = Instant::now() + Duration::from_secs(2);
    while reader.acks.lock().unwrap().acknowledged.lt(&3) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }

    assert_eq!(reader.acks.lock().unwrap().acknowledged, 3);
    assert_eq!(transport.requests.lock().unwrap().len(), 2);
    reader.close().unwrap();
    assert!(reader.ack_worker.is_none());
    cancellation.cancel();
}

#[test]
fn ack_worker_budget_fails_closed_and_is_reclaimed_on_close() {
    let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
    let open = |budget: Arc<H2XmuxAckWorkerBudget>| {
        let transport = Arc::new(ScriptedTransport::with_responses([Ok(response(
            200,
            true,
            framed([frame(DownlinkFrameType::Hello, 0, [])]),
        ))]));
        ReliableDownlinkReader::open_inner_with_ack_limiter(
            transport,
            request(),
            H2RequestCancellation::single(CancellationToken::new()),
            Arc::new(SystemDownlinkClock::new()),
            true,
            Arc::new(H2XmuxAckSlowProbeLimiter::default()),
            &budget,
        )
    };

    let mut first = open(Arc::clone(&budget)).unwrap();
    let Err(error) = open(Arc::clone(&budget)) else {
        panic!("second reliable session exceeded its ACK worker budget");
    };
    assert!(error.to_string().contains("ACK worker budget is exhausted"));
    first.close().unwrap();
    let mut replacement = open(budget).unwrap();
    replacement.close().unwrap();
}

#[test]
fn reliable_frames_deliver_payload_and_clean_close() {
    let body = framed([
        frame(DownlinkFrameType::Hello, 0, []),
        frame(DownlinkFrameType::Data, 0, b"hello".to_vec()),
        frame(DownlinkFrameType::Close, 5, []),
    ]);
    let transport = Arc::new(ScriptedTransport::with_responses([Ok(response(
        200, true, body,
    ))]));
    let mut reader = open_fake(transport);
    let mut output = Vec::new();
    reader.read_to_end(&mut output).unwrap();
    assert_eq!(output, b"hello");
}

#[test]
fn interrupted_body_reconnects_from_delivered_offset() {
    let first = framed([
        frame(DownlinkFrameType::Hello, 0, []),
        frame(DownlinkFrameType::Data, 0, b"abc".to_vec()),
    ]);
    let second = framed([
        frame(DownlinkFrameType::Hello, 3, []),
        frame(DownlinkFrameType::Data, 3, b"def".to_vec()),
        frame(DownlinkFrameType::Close, 6, []),
    ]);
    let transport = Arc::new(ScriptedTransport::with_responses([
        Ok(response(200, true, first)),
        Ok(response(200, true, second)),
    ]));
    let mut reader = open_fake(Arc::clone(&transport));
    let mut output = Vec::new();
    reader.read_to_end(&mut output).unwrap();
    assert_eq!(output, b"abcdef");

    let requests = transport.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].headers()[protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME).unwrap()],
        "3"
    );
}

#[test]
fn reconnect_cannot_downgrade_after_reliable_negotiation() {
    let first = framed([frame(DownlinkFrameType::Hello, 0, [])]);
    let transport = Arc::new(ScriptedTransport::with_responses([
        Ok(response(200, true, first)),
        Ok(response(200, false, Vec::new())),
    ]));
    let mut reader = open_fake(transport);
    let mut byte = [0u8; 1];
    assert_eq!(
        reader.read(&mut byte).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn delivered_byte_threshold_stages_nonblocking_ack_only_get() {
    let payload = vec![0x5a; RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD];
    let body = framed([
        frame(DownlinkFrameType::Hello, 0, []),
        frame(DownlinkFrameType::Data, 0, payload.clone()),
        frame(
            DownlinkFrameType::Close,
            u64::try_from(payload.len()).unwrap(),
            [],
        ),
    ]);
    let transport = Arc::new(ScriptedTransport::with_responses([
        Ok(response(200, true, body)),
        Ok(response(200, false, Vec::new())),
    ]));
    let mut reader = open_fake(Arc::clone(&transport));
    let mut output = vec![0u8; payload.len()];
    reader.read_exact(&mut output).unwrap();
    assert_eq!(output, payload);

    let requests = transport.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].headers()[protocol_header(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME).unwrap()],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(
        requests[1].headers()[protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME).unwrap()],
        RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD.to_string()
    );
    assert_eq!(requests[1].headers()[CACHE_CONTROL], "no-store");
}

#[tokio::test(flavor = "current_thread")]
async fn real_h2_stream_resumes_from_delivered_offset_and_closes_cleanly() {
    let cancellation = CancellationToken::new();
    let (servers, mut incoming) = tokio::sync::mpsc::unbounded_channel();
    let pool = Arc::new(Mutex::new(
        RealityH2PacketParentPool::with_duplex_test_spawner(
            tokio::runtime::Handle::current(),
            servers,
            cancellation.clone(),
        ),
    ));
    let (delivered, mut delivered_rx) = tokio::sync::oneshot::channel();
    let reader_task = tokio::task::spawn_blocking(move || -> io::Result<Vec<u8>> {
        let mut reader =
            RealityH2ReliableDownlinkReader::open(pool, request(), CancellationToken::new())?;
        let mut output = vec![0; 3];
        reader.read_exact(&mut output)?;
        let _ = delivered.send(());
        output.resize(6, 0);
        reader.read_exact(&mut output[3..])?;
        reader.close()?;
        Ok(output)
    });

    let server = incoming.recv().await.unwrap();
    let mut connection = h2::server::handshake(server).await.unwrap();
    let (initial, mut respond) = connection.accept().await.unwrap().unwrap();
    assert_eq!(initial.method(), Method::GET);
    assert_eq!(
        initial.headers()[protocol_header(RELIABLE_DOWNLINK_HEADER_NAME).unwrap()],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    let first = framed([
        frame(DownlinkFrameType::Hello, 0, []),
        frame(DownlinkFrameType::Data, 0, b"abc".to_vec()),
    ]);
    let response = reliable_h2_response();
    let mut body = respond.send_response(response, false).unwrap();
    body.send_data(Bytes::from(first), false).unwrap();
    tokio::select! {
        result = &mut delivered_rx => result.unwrap(),
        request = connection.accept() => panic!("request arrived before first payload delivery: {request:?}"),
    }
    body.send_reset(h2::Reason::CANCEL);

    let (resume, mut respond) = connection.accept().await.unwrap().unwrap();
    assert_eq!(resume.method(), Method::GET);
    assert_eq!(
        resume.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME).unwrap()],
        "3"
    );
    let second = framed([
        frame(DownlinkFrameType::Hello, 3, []),
        frame(DownlinkFrameType::Data, 3, b"def".to_vec()),
    ]);
    let response = reliable_h2_response();
    let mut resumed_body = respond.send_response(response, false).unwrap();
    resumed_body.send_data(Bytes::from(second), false).unwrap();

    let (mut close, mut respond) = connection.accept().await.unwrap().unwrap();
    if close
        .headers()
        .contains_key(protocol_header(RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME).unwrap())
    {
        assert_eq!(
            close.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME).unwrap()],
            "6"
        );
        assert_eq!(close.headers()[CACHE_CONTROL], "no-store");
        respond
            .send_response(
                http::Response::builder().status(200).body(()).unwrap(),
                true,
            )
            .unwrap();
        (close, respond) = connection.accept().await.unwrap().unwrap();
    }
    assert_eq!(
        close.headers()[protocol_header(RELIABLE_DOWNLINK_CLOSE_HEADER_NAME).unwrap()],
        RELIABLE_DOWNLINK_HEADER_VALUE
    );
    assert_eq!(
        close.headers()[protocol_header(RELIABLE_DOWNLINK_ACK_HEADER_NAME).unwrap()],
        "6"
    );
    assert_eq!(close.headers()[CACHE_CONTROL], "no-store");
    respond
        .send_response(
            http::Response::builder().status(200).body(()).unwrap(),
            true,
        )
        .unwrap();
    drop(resumed_body);

    let output = tokio::time::timeout(Duration::from_secs(3), reader_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(output, b"abcdef");
    cancellation.cancel();
}

fn r4_h2_context(
    endpoint: &CancellationToken,
    caller: &CancellationToken,
    local: &CancellationToken,
) -> H2DownlinkReadContext {
    H2DownlinkReadContext::new(
        endpoint.clone(),
        caller.clone(),
        local.clone(),
        Duration::from_secs(1),
        Instant::now() + Duration::from_secs(1),
    )
}

fn r4_h2_reader(context: H2DownlinkReadContext) -> RealityH2ReliableDownlinkReader {
    let transport = Arc::new(ScriptedTransport::with_responses([Ok(response(
        200,
        true,
        framed([frame(DownlinkFrameType::Hello, 0, [])]),
    ))]));
    let inner = ReliableDownlinkReader::open_inner(
        transport,
        request(),
        context.cancellation.clone(),
        Arc::new(FakeClock::default()),
        false,
    )
    .unwrap();
    RealityH2ReliableDownlinkReader {
        inner,
        xmux_request: None,
        xmux_continuation: None,
        h2_context: Some(context),
    }
}

fn r4_h2_classify(
    error: &io::Error,
    caller: &CancellationToken,
) -> Result<crate::SocksSessionTermination, crate::SocksSessionError> {
    crate::socks_session::classify_h2_read_error_for_test(
        crate::SocksRelayDirection::Downlink,
        error,
        caller,
    )
}

#[test]
fn h2_read_cancel_proof_accepts_only_original_caller_and_downlink() {
    let endpoint = CancellationToken::new();
    let caller = CancellationToken::new();
    let local = CancellationToken::new();
    let context = r4_h2_context(&endpoint, &caller, &local);
    let mut reader = r4_h2_reader(context.clone());
    // Cloning a context preserves the actual request-authority set.
    reader.h2_context = Some(context.clone());
    caller.cancel();
    let error = reader.read(&mut [0; 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(error.to_string(), "reliable downlink was cancelled");
    assert!(h2_caller_read_was_cancelled(&error, &caller));
    assert!(h2_caller_read_was_cancelled(&error, &caller.clone()));
    assert_eq!(
        r4_h2_classify(&error, &caller),
        Ok(crate::SocksSessionTermination::Cancelled)
    );
    let unrelated = CancellationToken::new();
    unrelated.cancel();
    assert!(!h2_caller_read_was_cancelled(&error, &unrelated));
    assert!(r4_h2_classify(&error, &unrelated).is_err());
    assert!(
        crate::socks_session::classify_h2_read_error_for_test(
            crate::SocksRelayDirection::Uplink,
            &error,
            &caller,
        )
        .is_err()
    );
    assert!(!h1_caller_read_was_cancelled(&error, &caller));
    let origin = h2_read_cancel_origin(&error).unwrap();
    assert!(origin.observation.matches(&context.cancellation));
    assert!(!origin.observation.authority_was_cancelled(0));
    assert!(origin.observation.authority_was_cancelled(1));
    assert!(!origin.observation.authority_was_cancelled(2));
}

#[test]
fn h2_read_cancel_proof_rejects_other_authorities_late_caller_and_replaced_context() {
    for source in 0..4 {
        let endpoint = CancellationToken::new();
        let caller = CancellationToken::new();
        let local = CancellationToken::new();
        let mut reader = r4_h2_reader(r4_h2_context(&endpoint, &caller, &local));
        match source {
            0 => endpoint.cancel(),
            1 => local.cancel(),
            2 => {
                // New authority set with identical token handles is still a
                // different request context; pointer identity must reject it.
                reader.h2_context = Some(r4_h2_context(&endpoint, &caller, &local));
                caller.cancel();
            }
            _ => {
                reader.h2_context = None;
                caller.cancel();
            }
        }
        let error = reader.read(&mut [0; 1]).unwrap_err();
        caller.cancel(); // final token state cannot rewrite the captured source
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(!h2_caller_read_was_cancelled(&error, &caller));
        assert!(r4_h2_classify(&error, &caller).is_err());
    }
}

#[test]
fn h2_read_binding_rejects_forged_kind_and_arbitrary_nested_sources() {
    let endpoint = CancellationToken::new();
    let caller = CancellationToken::new();
    let local = CancellationToken::new();
    let context = r4_h2_context(&endpoint, &caller, &local);
    let mut reader = r4_h2_reader(context.clone());
    caller.cancel();
    for (kind, message) in [
        (
            io::ErrorKind::ConnectionAborted,
            "reliable downlink was cancelled",
        ),
        (io::ErrorKind::ConnectionReset, "peer reset"),
        (io::ErrorKind::InvalidData, "protocol error"),
    ] {
        let error = bind_h2_read_cancellation(io::Error::new(kind, message), Some(&context));
        assert_eq!(error.kind(), kind);
        assert_eq!(error.to_string(), message);
        assert!(!h2_caller_read_was_cancelled(&error, &caller));
        assert!(r4_h2_classify(&error, &caller).is_err());
    }
    let raw = reliable_read_cancelled(
        &context.cancellation,
        ReliableReadCancellationPoint::ReadCheckpoint,
        "real typed source",
    );
    let nested = io::Error::new(io::ErrorKind::ConnectionAborted, raw);
    let returned = bind_h2_read_cancellation(nested, Some(&context));
    assert!(!h2_caller_read_was_cancelled(&returned, &caller));
    assert!(r4_h2_classify(&returned, &caller).is_err());
    let bound = reader.read(&mut [0; 1]).unwrap_err();
    assert!(h2_caller_read_was_cancelled(&bound, &caller));
    let nested = io::Error::new(bound.kind(), bound);
    assert!(!h2_caller_read_was_cancelled(&nested, &caller));
    assert!(r4_h2_classify(&nested, &caller).is_err());
}

#[test]
fn h2_cancel_does_not_replace_retained_protocol_reset_or_ack_failure() {
    let endpoint = CancellationToken::new();
    let caller = CancellationToken::new();
    let local = CancellationToken::new();
    let mut reader = r4_h2_reader(r4_h2_context(&endpoint, &caller, &local));
    reader.inner.active.as_mut().unwrap().buffered = framed([
        frame(DownlinkFrameType::Hello, 0, []),
        frame(DownlinkFrameType::Reset, 37, []),
    ]);
    let original = reader.read(&mut [0; 1]).unwrap_err();
    assert!(matches!(
        original
            .get_ref()
            .and_then(|error| error.downcast_ref::<DownlinkClientError>()),
        Some(DownlinkClientError::PeerReset(37))
    ));
    caller.cancel();
    assert!(r4_h2_classify(&original, &caller).is_err());
    let repeated = reader.read(&mut [0; 1]).unwrap_err();
    assert_eq!(repeated.kind(), io::ErrorKind::InvalidData);
    assert!(!h2_caller_read_was_cancelled(&repeated, &caller));
    assert!(r4_h2_classify(&repeated, &caller).is_err());

    let caller = CancellationToken::new();
    let mut reader = r4_h2_reader(r4_h2_context(&endpoint, &caller, &local));
    let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
    reader.inner.ack_worker = Some(AckWorker {
        stop: CancellationToken::new(),
        handle: None,
        failure: Arc::new(Mutex::new(Some(AckWorkerFailure {
            kind: io::ErrorKind::InvalidData,
            message: "recorded ACK protocol failure".to_owned(),
        }))),
        #[cfg(feature = "experimental-h2-async")]
        failure_timing: None,
        _budget: budget.try_acquire().unwrap(),
        #[cfg(feature = "experimental-h1-async-client")]
        qualification: None,
        #[cfg(feature = "experimental-h2-async")]
        timing: None,
    });
    caller.cancel();
    let error = reader.read(&mut [0; 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "recorded ACK protocol failure");
    assert!(!h2_caller_read_was_cancelled(&error, &caller));
    assert!(r4_h2_classify(&error, &caller).is_err());
    drop(reader);
    assert!(budget.try_acquire().is_some());
}

struct R5ResponseDuplex<R> {
    reader: R,
    writes: Arc<std::sync::atomic::AtomicUsize>,
}

impl<R: Read> Read for R5ResponseDuplex<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reader.read(output)
    }
}

impl<R> std::io::Write for R5ResponseDuplex<R> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.writes
            .fetch_add(input.len(), std::sync::atomic::Ordering::Relaxed);
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn r5_pending_response<R: Read>(
    reader: R,
    writes: Arc<std::sync::atomic::AtomicUsize>,
) -> crate::vless::PendingPlainVlessOutbound<R5ResponseDuplex<R>> {
    let plan = weneed_config_adapter::parse_vless_outbound_json(
        r#"{"address":"edge.example","port":443,"id":"00112233-4455-6677-8899-aabbccddeeff","encryption":"none"}"#,
    ).unwrap();
    crate::vless::VlessOutboundRuntime::from_plan(&plan)
        .unwrap()
        .send_request(
            R5ResponseDuplex { reader, writes },
            weneed_vless_wire::Destination {
                port: 443,
                address: weneed_vless_wire::Address::Domain("example.com".to_owned()),
            },
        )
        .unwrap()
}

fn r5_bind_response_error(
    error: crate::vless::VlessRuntimeError,
    caller: &CancellationToken,
) -> io::Error {
    crate::vless_xhttp_client::bind_h2_vless_response_read_error_for_test(error, caller)
}

#[test]
fn h2_vless_gate_proof_preserves_real_pending_wire_io_and_exact_caller() {
    let caller = CancellationToken::new();
    let reader = r4_h2_reader(r4_h2_context(
        &CancellationToken::new(),
        &caller,
        &CancellationToken::new(),
    ));
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pending = r5_pending_response(reader, writes.clone());
    let sent = writes.load(std::sync::atomic::Ordering::Relaxed);
    assert!(sent > 0);
    caller.cancel();
    let original = pending
        .read_response()
        .err()
        .expect("real response read fails");
    assert!(
        matches!(&original, crate::vless::VlessRuntimeError::Session(
        weneed_vless_session::SessionError::Wire(weneed_vless_wire::WireError::Io(inner))
    ) if h2_caller_read_was_cancelled(inner, &caller))
    );
    let message = original.to_string();
    let error = r5_bind_response_error(original, &caller);
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
    assert_eq!(error.to_string(), message);
    let original = error
        .get_ref()
        .unwrap()
        .source()
        .unwrap()
        .downcast_ref::<crate::vless::VlessRuntimeError>()
        .unwrap();
    assert!(matches!(original, crate::vless::VlessRuntimeError::Session(
        weneed_vless_session::SessionError::Wire(weneed_vless_wire::WireError::Io(inner))
    ) if h2_caller_read_was_cancelled(inner, &caller)));
    assert_eq!(
        r4_h2_classify(&error, &caller.clone()),
        Ok(crate::SocksSessionTermination::Cancelled)
    );
    let unrelated = CancellationToken::new();
    unrelated.cancel();
    assert!(r4_h2_classify(&error, &unrelated).is_err());
    assert!(
        crate::socks_session::classify_h2_read_error_for_test(
            crate::SocksRelayDirection::Uplink,
            &error,
            &caller
        )
        .is_err()
    );
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), sent);
    let nested = io::Error::new(io::ErrorKind::ConnectionAborted, error);
    assert!(r4_h2_classify(&nested, &caller).is_err());
}

struct R5OneError(Option<io::Error>);
impl Read for R5OneError {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(self
            .0
            .take()
            .expect("failed response prefix must not be retried"))
    }
}

#[test]
fn h2_vless_gate_rejects_fake_nested_other_caller_and_late_caller() {
    let endpoint = CancellationToken::new();
    let caller = CancellationToken::new();
    let local = CancellationToken::new();
    let reader = r4_h2_reader(r4_h2_context(&endpoint, &caller, &local));
    let pending = r5_pending_response(reader, Arc::new(std::sync::atomic::AtomicUsize::new(0)));
    endpoint.cancel();
    let error = pending.read_response().err().unwrap();
    caller.cancel(); // inner observed endpoint alone; gate cannot refresh it
    let bound = r5_bind_response_error(error, &caller);
    assert!(r4_h2_classify(&bound, &caller).is_err());

    let caller = CancellationToken::new();
    let mut reader = r4_h2_reader(r4_h2_context(
        &CancellationToken::new(),
        &caller,
        &CancellationToken::new(),
    ));
    caller.cancel();
    let original = reader.read(&mut [0; 1]).unwrap_err();
    let nested = io::Error::new(io::ErrorKind::ConnectionAborted, original);
    for raw in [
        io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "reliable downlink was cancelled",
        ),
        nested,
    ] {
        let pending = r5_pending_response(
            R5OneError(Some(raw)),
            Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        );
        let error = r5_bind_response_error(pending.read_response().err().unwrap(), &caller);
        assert!(r4_h2_classify(&error, &caller).is_err());
    }
    let original = reader.read(&mut [0; 1]).unwrap_err();
    assert!(h2_caller_read_was_cancelled(&original, &caller));
    let pending = r5_pending_response(
        R5OneError(Some(original)),
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    );
    let other = CancellationToken::new();
    other.cancel();
    let error = r5_bind_response_error(pending.read_response().err().unwrap(), &other);
    assert!(r4_h2_classify(&error, &other).is_err());
    assert!(r4_h2_classify(&error, &caller).is_err());
}

#[test]
fn h2_vless_gate_preserves_wire_addons_and_encryption_errors() {
    let caller = CancellationToken::new();
    caller.cancel();
    let pending = r5_pending_response(
        std::io::Cursor::new(vec![1, 0]),
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    );
    let wire = pending.read_response().err().unwrap();
    assert!(matches!(
        wire,
        crate::vless::VlessRuntimeError::Session(weneed_vless_session::SessionError::Wire(
            weneed_vless_wire::WireError::UnsupportedVersion(1)
        ))
    ));
    let mut response = Vec::new();
    weneed_vless_wire::encode_response(
        &mut response,
        &weneed_vless_wire::HeaderAddons {
            flow: weneed_vless_wire::VISION_FLOW.to_owned(),
            seed: Vec::new(),
        },
    )
    .unwrap();
    let addons = r5_pending_response(
        std::io::Cursor::new(response),
        Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    )
    .read_response()
    .err()
    .unwrap();
    assert!(matches!(
        addons,
        crate::vless::VlessRuntimeError::UnexpectedResponseAddons
    ));
    for original in [
        wire,
        addons,
        crate::vless::VlessRuntimeError::Encryption(
            crate::vless::VlessEncryptionError::StatePoisoned,
        ),
    ] {
        let message = original.to_string();
        let error = r5_bind_response_error(original, &caller);
        assert_eq!(error.to_string(), message);
        assert!(
            error
                .get_ref()
                .unwrap()
                .downcast_ref::<crate::vless::VlessRuntimeError>()
                .is_some()
        );
        assert!(r4_h2_classify(&error, &caller).is_err());
    }
    let expired = io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "VLESS response context expired",
    );
    assert!(r4_h2_classify(&expired, &caller).is_err());
}

struct R5ResponsePrefix {
    first: bool,
    reader: RealityH2ReliableDownlinkReader,
    reads: Arc<std::sync::atomic::AtomicUsize>,
}
impl Read for R5ResponsePrefix {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        self.reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self.first {
            self.first = false;
            output[0] = 0;
            Ok(1)
        } else {
            self.reader.read(output)
        }
    }
}

#[test]
fn h2_vless_pending_one_byte_prefix_cancel_is_consuming_without_replay() {
    let caller = CancellationToken::new();
    let reader = r4_h2_reader(r4_h2_context(
        &CancellationToken::new(),
        &caller,
        &CancellationToken::new(),
    ));
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pending = r5_pending_response(
        R5ResponsePrefix {
            first: true,
            reader,
            reads: reads.clone(),
        },
        writes.clone(),
    );
    let sent = writes.load(std::sync::atomic::Ordering::Relaxed);
    caller.cancel();
    let error = pending
        .read_response()
        .err()
        .expect("response version read then cancellation");
    let error = r5_bind_response_error(error, &caller);
    assert_eq!(
        r4_h2_classify(&error, &caller),
        Ok(crate::SocksSessionTermination::Cancelled)
    );
    assert_eq!(reads.load(std::sync::atomic::Ordering::Relaxed), 2);
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), sent);
    // read_response consumed Pending and the gate's existing pending.take
    // remains terminal. This adapter neither reissues a request nor retries a prefix.
}

fn r3_h1_reader(context: H1DownlinkReadContext) -> H1ReliableDownlinkReader {
    let transport = Arc::new(ScriptedTransport::with_responses([Ok(response(
        200,
        true,
        framed([frame(DownlinkFrameType::Hello, 0, [])]),
    ))]));
    let inner = ReliableDownlinkReader::open_inner(
        transport,
        request(),
        context.cancellation.clone(),
        Arc::new(FakeClock::default()),
        false,
    )
    .unwrap();
    H1ReliableDownlinkReader {
        inner,
        xmux_lifetime: None,
        h1_context: Some(context),
        #[cfg(feature = "experimental-h1-async-client")]
        read_operations: 0,
    }
}

fn r3_context(
    endpoint: &CancellationToken,
    caller: &CancellationToken,
    local: &CancellationToken,
) -> H1DownlinkReadContext {
    H1DownlinkReadContext::new(
        endpoint.clone(),
        caller.clone(),
        local.clone(),
        Duration::from_secs(1),
        Instant::now() + Duration::from_secs(1),
    )
}

#[test]
fn h1_read_cancel_proof_binds_actual_authority_and_preserves_raw_kind() {
    for _ in 0..3 {
        let endpoint = CancellationToken::new();
        let caller = CancellationToken::new();
        let local = CancellationToken::new();
        let mut reader = r3_h1_reader(r3_context(&endpoint, &caller, &local));
        caller.cancel();
        let error = reader.read(&mut [0; 1]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(error.to_string(), "reliable downlink was cancelled");
        assert!(h1_caller_read_was_cancelled(&error, &caller));
        assert!(h1_caller_read_was_cancelled(&error, &caller.clone()));
        assert_eq!(
            crate::socks_session::classify_h1_downlink_error_for_test(&error, &caller),
            Ok(crate::SocksSessionTermination::Cancelled)
        );
        let unrelated = CancellationToken::new();
        unrelated.cancel();
        assert!(!h1_caller_read_was_cancelled(&error, &unrelated));
        assert!(
            crate::socks_session::classify_h1_downlink_error_for_test(&error, &unrelated)
                .is_err()
        );
        let (_, origin) = h1_read_cancel_origin(&error).unwrap();
        assert!(!origin.observation.authority_was_cancelled(0));
        assert!(origin.observation.authority_was_cancelled(1));
        assert!(!origin.observation.authority_was_cancelled(2));
    }
}

#[test]
fn h1_read_cancel_proof_rejects_local_endpoint_and_replaced_request_context() {
    for source in 0..3 {
        let endpoint = CancellationToken::new();
        let caller = CancellationToken::new();
        let local = CancellationToken::new();
        let mut reader = r3_h1_reader(r3_context(&endpoint, &caller, &local));
        if source == 2 {
            // Same token handles but a different request authority set.
            // This models a misbound error from another H1 read context.
            reader.h1_context = Some(r3_context(&endpoint, &caller, &local));
            caller.cancel();
        } else if source == 0 {
            endpoint.cancel();
        } else {
            local.cancel();
        }
        let error = reader.read(&mut [0; 1]).unwrap_err();
        caller.cancel(); // a late caller cancellation cannot rewrite proof
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert!(!h1_caller_read_was_cancelled(&error, &caller));
        assert!(
            crate::socks_session::classify_h1_downlink_error_for_test(&error, &caller).is_err()
        );
    }
}

#[test]
fn h1_read_binding_preserves_rst_protocol_and_preexisting_hard_errors() {
    let endpoint = CancellationToken::new();
    let caller = CancellationToken::new();
    let local = CancellationToken::new();
    let context = r3_context(&endpoint, &caller, &local);
    for (kind, label) in [
        (io::ErrorKind::ConnectionReset, "controlled peer RST"),
        (
            io::ErrorKind::ConnectionAborted,
            "reliable downlink was cancelled",
        ),
        (io::ErrorKind::InvalidData, "controlled protocol failure"),
    ] {
        let raw = io::Error::new(kind, label);
        caller.cancel();
        let returned = bind_h1_read_cancellation(raw, Some(&context), 7);
        assert_eq!(returned.kind(), kind);
        assert_eq!(returned.to_string(), label);
        assert!(!h1_caller_read_was_cancelled(&returned, &caller));
    }
    // The actual reliable controller's typed protocol error also remains
    // intact when Core cancellation is published before the caller handles it.
    let mut reader = r3_h1_reader(r3_context(
        &CancellationToken::new(),
        &CancellationToken::new(),
        &CancellationToken::new(),
    ));
    reader.inner.active.as_mut().unwrap().buffered = b"invalid reliable preface".to_vec();
    let error = reader.read(&mut [0; 1]).unwrap_err();
    caller.cancel();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!h1_caller_read_was_cancelled(&error, &caller));
}

struct R3CancelOnBodyRead {
    caller: CancellationToken,
    entered: Arc<std::sync::atomic::AtomicBool>,
}

impl Read for R3CancelOnBodyRead {
    fn read(&mut self, _output: &mut [u8]) -> io::Result<usize> {
        self.entered
            .store(true, std::sync::atomic::Ordering::Release);
        self.caller.cancel();
        Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "body read interrupted",
        ))
    }
}

#[test]
fn h1_inflight_body_cancel_reaches_the_real_read_checkpoint_and_sync_classifier() {
    for _ in 0..3 {
        let endpoint = CancellationToken::new();
        let caller = CancellationToken::new();
        let local = CancellationToken::new();
        let mut reader = r3_h1_reader(r3_context(&endpoint, &caller, &local));
        let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        reader.inner.active.as_mut().unwrap().body = Box::new(R3CancelOnBodyRead {
            caller: caller.clone(),
            entered: Arc::clone(&entered),
        });
        let error = reader.read(&mut [0; 1]).unwrap_err();
        assert!(entered.load(std::sync::atomic::Ordering::Acquire));
        assert!(h1_caller_read_was_cancelled(&error, &caller));
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(error.to_string(), "reliable downlink was cancelled");
        assert_eq!(
            crate::socks_session::classify_h1_downlink_error_for_test(&error, &caller),
            Ok(crate::SocksSessionTermination::Cancelled)
        );
    }
}

#[test]
fn h1_cancel_does_not_replace_recorded_protocol_reset_or_ack_worker_failure() {
    let endpoint = CancellationToken::new();
    let caller = CancellationToken::new();
    let local = CancellationToken::new();
    let mut reader = r3_h1_reader(r3_context(&endpoint, &caller, &local));
    reader.inner.active.as_mut().unwrap().buffered = framed([
        frame(DownlinkFrameType::Hello, 0, []),
        frame(DownlinkFrameType::Reset, 37, []),
    ]);
    let original = reader.read(&mut [0; 1]).unwrap_err();
    assert_eq!(original.kind(), io::ErrorKind::InvalidData);
    assert!(matches!(
        original
            .get_ref()
            .and_then(|error| error.downcast_ref::<DownlinkClientError>()),
        Some(DownlinkClientError::PeerReset(37))
    ));
    caller.cancel();
    assert!(
        crate::socks_session::classify_h1_downlink_error_for_test(&original, &caller).is_err()
    );
    let repeated = reader.read(&mut [0; 1]).unwrap_err();
    assert_eq!(repeated.kind(), io::ErrorKind::InvalidData);
    assert!(!h1_caller_read_was_cancelled(&repeated, &caller));

    let caller = CancellationToken::new();
    let mut reader = r3_h1_reader(r3_context(&endpoint, &caller, &local));
    let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
    reader.inner.ack_worker = Some(AckWorker {
        stop: CancellationToken::new(),
        handle: None,
        failure: Arc::new(Mutex::new(Some(AckWorkerFailure {
            kind: io::ErrorKind::InvalidData,
            message: "recorded ACK protocol failure".to_owned(),
        }))),
        #[cfg(feature = "experimental-h2-async")]
        failure_timing: None,
        _budget: budget.try_acquire().unwrap(),
        #[cfg(feature = "experimental-h1-async-client")]
        qualification: None,
        #[cfg(feature = "experimental-h2-async")]
        timing: None,
    });
    caller.cancel();
    let error = reader.read(&mut [0; 1]).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "recorded ACK protocol failure");
    assert!(!h1_caller_read_was_cancelled(&error, &caller));
    assert!(
        crate::socks_session::classify_h1_downlink_error_for_test(&error, &caller).is_err()
    );
    drop(reader);
    assert!(budget.try_acquire().is_some());
}

#[cfg(feature = "experimental-h1-async-client")]
#[test]
fn h1_cancel_observation_has_one_source_return_pair_with_exact_read_identity() {
    let run = crate::H1AckQualification::new(1, 1, 16).unwrap();
    let observation = run.session(0).unwrap();
    observation.bind_protocol_session("r3-controlled-h1-read");
    let endpoint = CancellationToken::new();
    let caller = CancellationToken::new();
    let local = CancellationToken::new();
    let mut reader = r3_h1_reader(r3_context(&endpoint, &caller, &local));
    let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
    reader.inner.ack_worker = Some(AckWorker {
        stop: CancellationToken::new(),
        handle: None,
        failure: Arc::new(Mutex::new(None)),
        #[cfg(feature = "experimental-h2-async")]
        failure_timing: None,
        _budget: budget.try_acquire().unwrap(),
        qualification: Some(observation.clone()),
        #[cfg(feature = "experimental-h2-async")]
        timing: None,
    });
    let invoked = Instant::now();
    caller.cancel();
    let error = reader.read(&mut [0; 1]).unwrap_err();
    observe_h1_caller_read_cancelled(&error, &caller, &observation);
    let snapshot = observation.snapshot();
    assert_eq!(
        snapshot.protocol_session_id.as_deref(),
        Some("r3-controlled-h1-read")
    );
    assert_eq!(snapshot.events.len(), 2);
    assert_eq!(
        snapshot.events[0].kind,
        H1AckQualificationEventKind::ReadCancellationSource
    );
    assert_eq!(
        snapshot.events[1].kind,
        H1AckQualificationEventKind::FrontendIoReturned
    );
    assert_eq!(snapshot.events[0].operation, Some(1));
    assert_eq!(snapshot.events[1].operation, Some(1));
    assert!(invoked <= snapshot.events[0].at);
    assert!(snapshot.events[0].at <= snapshot.events[1].at);
    assert!(snapshot.events[1].at <= Instant::now());
    assert_eq!(snapshot.events[0].detail, snapshot.events[1].detail);
    let unrelated = CancellationToken::new();
    unrelated.cancel();
    observe_h1_caller_read_cancelled(&error, &unrelated, &observation);
    assert_eq!(observation.snapshot().events.len(), 2);
}
