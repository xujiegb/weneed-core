// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

// Producer seam only: actual ACK execution/timer/join, no HTTP network.
use super::*;
use crate::xhttp_h1_async_timer::{ACK_CHECK_INTERVAL, AckCheckTimer};
use std::sync::atomic::AtomicUsize;
use weneed_transport_core::downlink::{
    RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_VALUE,
};

struct EmptyBody;
#[allow(
    clippy::unused_async_trait_impl,
    reason = "Test stub implements async NativeResponseBody trait without awaiting"
)]
impl NativeResponseBody for EmptyBody {
    fn finish_establishment(&mut self) {}
    async fn ensure_read_ready(&mut self) -> io::Result<()> {
        Ok(())
    }
    fn consume_ready(&mut self, _: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(Some(0))
    }
    async fn read<'a>(&'a mut self, _: &'a mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}
struct NoNetwork;
impl AsyncDownlinkTransport for NoNetwork {
    type Body = EmptyBody;
    fn open(
        &self,
        _: PacketParent,
        _: Request<()>,
        _: Duration,
    ) -> AsyncDownlinkFuture<Result<NativeHttpResponse<EmptyBody>, DownlinkOpenError>> {
        Box::pin(async {
            let mut headers = HeaderMap::new();
            for name in [
                RELIABLE_DOWNLINK_HEADER_NAME,
                RELIABLE_DOWNLINK_ACK_ECHO_HEADER_NAME,
            ] {
                headers.insert(
                    http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                    http::HeaderValue::from_static(RELIABLE_DOWNLINK_HEADER_VALUE),
                );
            }
            Ok(NativeHttpResponse {
                status: 200,
                headers,
                body: EmptyBody,
            })
        })
    }
}
#[derive(Default)]
struct Tasks {
    retired: Mutex<Vec<AsyncDownlinkFuture<()>>>,
}
impl AsyncDownlinkTasks for Tasks {
    fn spawn(&self, future: AsyncDownlinkFuture<()>) -> io::Result<JoinHandle<()>> {
        Ok(tokio::spawn(future))
    }
    fn retire(&self, future: AsyncDownlinkFuture<()>) {
        let mut retired = self.retired.lock().unwrap();
        assert!(retired.is_empty());
        retired.push(future);
    }
}
struct TimingCapture {
    events: Mutex<Vec<AckTimingEvent>>,
    periodic: Notify,
    failed: Notify,
}
impl AckTimingObserver for TimingCapture {
    fn record(&self, event: AckTimingEvent) {
        let mut events = self.events.lock().unwrap();
        assert!(events.len() < 256, "bounded producer capture overflow");
        events.push(event);
        drop(events);
        if matches!(
            event,
            AckTimingEvent::CheckFinished {
                cause: AckCheckCause::Periodic,
                ..
            }
        ) {
            self.periodic.notify_one();
        }
        if matches!(event, AckTimingEvent::Failed { .. }) {
            self.failed.notify_one();
        }
    }
}
struct Observer {
    timing: Arc<TimingCapture>,
    raw: AtomicUsize,
}
impl AsyncAckObserver for Observer {
    fn record(&self, _: AsyncAckObservation) {
        self.raw.fetch_add(1, Ordering::Relaxed);
    }
    fn timing_observer(&self) -> Option<Arc<dyn AckTimingObserver>> {
        Some(self.timing.clone())
    }
}
struct RawOnly;
impl AsyncAckObserver for RawOnly {
    fn record(&self, _: AsyncAckObservation) {}
}

fn assert_failure_task_events(events: &[AckTimingEvent], case: usize) {
    // A retained execution error or Tokio cancellation join error can
    // both have panicked=false; Failed carries the missing truth.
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
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, AckTimingEvent::Exited { .. }))
            .count(),
        usize::from(case != 2)
    );
}

fn failure_categories(events: &[AckTimingEvent]) -> Vec<&'static str> {
    events.iter().filter_map(|event| match event {
        AckTimingEvent::Failed { category, .. } => Some(*category),
        _ => None,
    }).collect()
}

#[tokio::test(flavor = "current_thread")]
async fn native_ack_failure_observation_covers_retained_error_and_abnormal_join_once() {
    for case in 0..3 {
        let abort = case != 0;
        let mut timer = AckCheckTimer::new(1).unwrap();
        let timer_handle = timer.handle();
        if !abort {
            timer.shutdown().unwrap();
        }
        let capture = Arc::new(TimingCapture {
            events: Mutex::new(Vec::with_capacity(256)),
            periodic: Notify::new(),
            failed: Notify::new(),
        });
        let observer = Arc::new(Observer {
            timing: capture.clone(),
            raw: AtomicUsize::new(0),
        });
        let tasks = Arc::new(Tasks::default());
        let budget = Arc::new(H2XmuxAckWorkerBudget::new(1));
        let mut reader = NativeReliableDownlinkReader::open(
            Arc::new(NoNetwork),
            Request::builder()
                .uri("https://example.com/qualification")
                .body(())
                .unwrap(),
            AsyncReliableDownlinkOptions {
                cancellation: XhttpRequestCancellation::single(CancellationToken::new()),
                timer: timer_handle,
                tasks: tasks.clone(),
                slow_limiter: Arc::new(H2XmuxAckSlowProbeLimiter::default()),
                worker_budget: budget.clone(),
                observer: Some(observer),
            },
        )
        .await
        .unwrap();
        let entered = if case == 1 {
            let entered =
                tokio::time::timeout(Duration::from_secs(1), capture.periodic.notified())
                    .await
                    .is_ok();
            // Ensure the original task installed AckTaskExit before abort.
            reader.ack_task.as_ref().unwrap().abort();
            entered
        } else {
            if case == 2 {
                // current_thread has not polled the spawned ACK future:
                // only retirement can observe this real failed join.
                reader.ack_task.as_ref().unwrap().abort();
            }
            true
        };
        let failure_seen = if case == 2 {
            true
        } else {
            tokio::time::timeout(Duration::from_secs(1), capture.failed.notified())
                .await
                .is_ok()
        };
        let close = reader.close().await;
        // A second close must not manufacture another failure observation.
        reader.close().await.unwrap();
        drop(reader);
        let retired = std::mem::take(&mut *tasks.retired.lock().unwrap());
        for retirement in retired {
            retirement.await;
        }
        if abort {
            timer.shutdown().unwrap();
        }
        assert!(entered && failure_seen);
        assert!(close.is_err());
        let events = capture.events.lock().unwrap();
        let failures = failure_categories(&events);
        assert_eq!(
            failures,
            vec![match case {
                0 => "native_task_error",
                1 => "native_task_unexpected_exit",
                _ => "native_task_join_failed",
            }]
        );
        assert_failure_task_events(&events, case);
        assert_eq!(timer.snapshot().active, 0);
        assert!(!timer.snapshot().helper_alive);
        assert!(budget.try_acquire().is_some());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_ack_timing_seam_records_registration_checks_exit_and_actual_join() {
    assert!(RawOnly.timing_observer().is_none());
    let mut timer = AckCheckTimer::new(1).unwrap();
    let capture = Arc::new(TimingCapture {
        events: Mutex::new(Vec::with_capacity(256)),
        periodic: Notify::new(),
        failed: Notify::new(),
    });
    let observer = Arc::new(Observer {
        timing: capture.clone(),
        raw: AtomicUsize::new(0),
    });
    let tasks = Arc::new(Tasks::default());
    let mut reader = NativeReliableDownlinkReader::open(
        Arc::new(NoNetwork),
        Request::builder()
            .uri("https://example.com/qualification")
            .body(())
            .unwrap(),
        AsyncReliableDownlinkOptions {
            cancellation: XhttpRequestCancellation::single(CancellationToken::new()),
            timer: timer.handle(),
            tasks: tasks.clone(),
            slow_limiter: Arc::new(H2XmuxAckSlowProbeLimiter::default()),
            worker_budget: Arc::new(H2XmuxAckWorkerBudget::new(1)),
            observer: Some(observer.clone()),
        },
    )
    .await
    .unwrap();
    let periodic_seen = tokio::time::timeout(Duration::from_secs(1), capture.periodic.notified())
        .await
        .is_ok();
    let close = reader.close().await;
    drop(reader);
    let retired = std::mem::take(&mut *tasks.retired.lock().unwrap());
    for retirement in retired {
        retirement.await;
    }
    timer.shutdown().unwrap();
    close.unwrap();
    assert!(periodic_seen);
    let events = capture.events.lock().unwrap();
    let (checked, id) = events
        .iter()
        .find_map(|event| match event {
            AckTimingEvent::CheckStarted {
                cause: AckCheckCause::Periodic,
                at,
                timer_registration_id: Some(id),
            } => Some((*at, *id)),
            _ => None,
        })
        .unwrap();
    let wait = events
        .iter()
        .find_map(|event| match event {
            AckTimingEvent::WaitRegistered(wait) if wait.timer_registration_id == Some(id) => {
                Some(*wait)
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(
        wait.planned.duration_since(wait.registered),
        ACK_CHECK_INTERVAL
    );
    assert!(checked >= wait.planned);
    let exited = events
        .iter()
        .position(|event| matches!(event, AckTimingEvent::Exited { .. }))
        .unwrap();
    let joined = events
        .iter()
        .position(|event| {
            matches!(
                event,
                AckTimingEvent::Joined {
                    panicked: false,
                    ..
                }
            )
        })
        .unwrap();
    assert!(joined > exited);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, AckTimingEvent::Failed { .. }))
    );
    assert!(observer.raw.load(Ordering::Relaxed) > 0);
    assert_eq!(timer.snapshot().active, 0);
    assert!(!timer.snapshot().helper_alive);
}
