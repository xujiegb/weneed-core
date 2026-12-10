// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::sync::Barrier;
use std::sync::mpsc;
use std::thread;

use weneed_config_adapter::{parse_xhttp_json, parse_xmux_json};
use weneed_transport_core::PacketParent;

use super::*;
use crate::xhttp_packet_request::{
    PacketCommittedOutcome, PacketHeader, PacketHttpEndpoint, PacketHttpRequest,
    PacketHttpScheme, PacketParentLease, PacketUncommittedExchange, PacketUpSelection,
    ResolvedPacketFetchHeaders,
};
use crate::xhttp_packet_session::PacketUpSessionPhase;
use crate::xhttp_packet_up::PacketHttpAck;

#[derive(Default)]
struct FakeRandom {
    samples: VecDeque<i32>,
}

impl FakeRandom {
    fn with_samples(samples: impl IntoIterator<Item = i32>) -> Self {
        Self {
            samples: samples.into_iter().collect(),
        }
    }
}

impl PacketRequestRandom for FakeRandom {
    fn sample_inclusive(
        &mut self,
        from: i32,
        _to: i32,
    ) -> Result<i32, PacketRequestRandomError> {
        Ok(self.samples.pop_front().unwrap_or(from))
    }

    fn tokenish_padding(
        &mut self,
        target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        Ok("A".repeat(target_huffman_bytes))
    }
}

struct FakeClock {
    now: Mutex<Instant>,
}

impl FakeClock {
    fn new(now: Instant) -> Self {
        Self {
            now: Mutex::new(now),
        }
    }

    fn advance(&self, duration: Duration) {
        let mut now = self.now.lock().unwrap();
        *now = now.checked_add(duration).unwrap();
    }
}

impl XmuxClock for FakeClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap()
    }
}

#[derive(Default)]
struct FakeTransportState {
    created: AtomicUsize,
    dropped: AtomicUsize,
    acquisitions: AtomicUsize,
    active_commits: AtomicUsize,
    max_active_commits: AtomicUsize,
    commit_barrier: Mutex<Option<Arc<Barrier>>>,
    drop_gate: Mutex<Option<DropGate>>,
}

struct DropGate {
    entered: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
}

struct FakePool {
    shared: Arc<FakeTransportState>,
}

impl Drop for FakePool {
    fn drop(&mut self) {
        if let Some(gate) = self.shared.drop_gate.lock().unwrap().as_ref() {
            gate.entered.send(()).unwrap();
            gate.release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        self.shared.dropped.fetch_add(1, Ordering::AcqRel);
    }
}

impl PacketParentPool for FakePool {
    type Lease = FakeLease;

    fn acquire(
        &mut self,
        _requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        self.shared.acquisitions.fetch_add(1, Ordering::AcqRel);
        Ok(FakeLease {
            shared: Arc::clone(&self.shared),
        })
    }
}

struct FakeLease {
    shared: Arc<FakeTransportState>,
}

impl PacketParentLease for FakeLease {
    type Exchange = FakeExchange;

    fn stage(
        self,
        request: PacketHttpRequest,
    ) -> Result<Self::Exchange, PacketPreflightFailure> {
        Ok(FakeExchange {
            shared: self.shared,
            request,
        })
    }
}

struct FakeExchange {
    shared: Arc<FakeTransportState>,
    request: PacketHttpRequest,
}

impl PacketUncommittedExchange for FakeExchange {
    fn commit(self) -> PacketCommittedOutcome {
        let active = self.shared.active_commits.fetch_add(1, Ordering::AcqRel) + 1;
        self.shared
            .max_active_commits
            .fetch_max(active, Ordering::AcqRel);
        let barrier = self.shared.commit_barrier.lock().unwrap().clone();
        if let Some(barrier) = barrier {
            barrier.wait();
        }
        self.shared.active_commits.fetch_sub(1, Ordering::AcqRel);
        PacketCommittedOutcome::Response {
            status: 200,
            ack: PacketHttpAck::Value(self.request.plan().sequence().to_string().into_bytes()),
        }
    }
}

fn request_template() -> Arc<PacketRequestTemplate> {
    let endpoint = PacketHttpEndpoint::new(PacketHttpScheme::Https, "example.com").unwrap();
    let headers = ResolvedPacketFetchHeaders::new(vec![
        PacketHeader::new("User-Agent", b"R6W-test".to_vec()).unwrap(),
    ])
    .unwrap();
    Arc::new(
        PacketRequestTemplate::from_xhttp(
            &parse_xhttp_json(r#"{"mode":"packet-up","xPaddingBytes":"1-1"}"#).unwrap(),
            PacketUpSelection::Explicit,
            endpoint,
            headers,
        )
        .unwrap(),
    )
}

fn manager(
    source: &str,
    shared: Arc<FakeTransportState>,
    clock: Arc<dyn XmuxClock>,
) -> H2XmuxManager<FakePool> {
    let plan = parse_xmux_json(source).unwrap();
    H2XmuxManager::with_clock(
        &plan,
        FakeRandom::default(),
        move || {
            shared.created.fetch_add(1, Ordering::AcqRel);
            FakePool {
                shared: Arc::clone(&shared),
            }
        },
        clock,
    )
    .unwrap()
}

fn admit(manager: &H2XmuxManager<FakePool>) -> H2XmuxPacketUpSession<FakePool> {
    manager
        .admit(request_template(), &mut FakeRandom::default())
        .unwrap()
}

fn drive(session: &H2XmuxPacketUpSession<FakePool>, byte: u8) {
    session
        .reserve(vec![byte])
        .unwrap()
        .drive_planned(&mut FakeRandom::default())
        .unwrap();
}

fn system_clock() -> Arc<dyn XmuxClock> {
    Arc::new(SystemXmuxClock)
}

#[cfg(any(
    feature = "experimental-h1-async-client",
    feature = "experimental-h2-async"
))]
mod native_async_tests {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll, Wake, Waker};

    use super::*;
    use crate::xhttp_packet_up::{PacketHttpAttemptOutcome, complete_packet_http_attempt};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn poll_native<F: Future + Send>(
        future: Pin<&mut F>,
        wake_count: &Arc<WakeCount>,
    ) -> Poll<F::Output> {
        let waker = Waker::from(Arc::clone(wake_count));
        future.poll(&mut Context::from_waker(&waker))
    }

    // usize deliberately has no PacketParentPool implementation. These
    // tests exercise real XMUX accounting without a transport or runtime.
    fn native_manager(source: &str) -> (H2XmuxManager<usize>, Arc<AtomicUsize>) {
        let created = Arc::new(AtomicUsize::new(0));
        let factory_created = Arc::clone(&created);
        let manager = H2XmuxManager::new(
            &parse_xmux_json(source).unwrap(),
            FakeRandom::default(),
            move || factory_created.fetch_add(1, Ordering::AcqRel) + 1,
        )
        .unwrap();
        (manager, created)
    }

    fn new_cancellation() -> XhttpRequestCancellation {
        XhttpRequestCancellation::single(weneed_reality_server_flight::CancellationToken::new())
    }

    fn native_admit(
        manager: &H2XmuxManager<usize>,
        cancellation: &XhttpRequestCancellation,
    ) -> H2XmuxPacketUpSession<usize> {
        let mut random = FakeRandom::default();
        let mut future =
            Box::pin(manager.admit_async(request_template(), &mut random, cancellation));
        let Poll::Ready(Ok(session)) =
            poll_native(future.as_mut(), &Arc::new(WakeCount::default()))
        else {
            panic!("pure native admission did not complete");
        };
        session
    }

    fn confirm_packet(guard: H2XmuxAsyncOperationGuard<usize>, operation: PacketUpOperation) {
        let (packet_guard, packet) = operation.begin_drive().unwrap();
        let (in_flight, attempt) = packet.begin();
        let weneed_transport_core::PacketProgress::Delivered(delivery) =
            complete_packet_http_attempt(
                in_flight,
                PacketHttpAttemptOutcome::Response {
                    status: 200,
                    ack: PacketHttpAck::Value(attempt.expected_ack().to_vec()),
                },
            )
        else {
            panic!("exact ACK did not complete the original packet");
        };
        guard
            .finish(packet_guard.finish_drive(Ok(delivery)))
            .unwrap();
    }

    #[test]
    fn shared_async_manager_preserves_soft_overflow_at_capacity() {
        let (manager, created) = native_manager(
            r#"{"maxConcurrency":1,"maxConnections":1,"hMaxRequestTimes":0,"hMaxReusableSecs":0}"#,
        );
        let cancellation = new_cancellation();
        let first = native_admit(&manager, &cancellation);
        let mut random = FakeRandom::default();
        let mut next =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        let Poll::Ready(Ok(second)) =
            poll_native(next.as_mut(), &Arc::new(WakeCount::default()))
        else {
            panic!("shared H1-compatible manager unexpectedly waited at its soft limit");
        };
        drop(next);
        assert!(Arc::ptr_eq(
            &first.lifetime.admission,
            &second.lifetime.admission
        ));
        assert_eq!(first.lifetime.admission.status().running(), 2);
        assert_eq!(created.load(Ordering::Acquire), 1);
        drop(second);
        assert_eq!(first.lifetime.admission.status().running(), 1);
    }

    #[cfg(feature = "experimental-h2-async")]
    fn bounded_manager() -> H2XmuxManager<usize> {
        H2XmuxManager::new_with_bounded_async_admission(
            &parse_xmux_json(
                r#"{"maxConcurrency":1,"maxConnections":1,"hMaxRequestTimes":0,"hMaxReusableSecs":0}"#,
            )
            .unwrap(),
            FakeRandom::default(),
            || 1,
        )
        .unwrap()
    }

    #[cfg(feature = "experimental-h2-async")]
    #[test]
    fn h2_capacity_wait_resumes_after_owner_release() {
        let manager = bounded_manager();
        let cancellation = new_cancellation();
        let first = native_admit(&manager, &cancellation);
        let client = Arc::clone(&first.lifetime.admission);
        let wakes = Arc::new(WakeCount::default());
        let mut random = FakeRandom::default();
        let mut next =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        assert!(poll_native(next.as_mut(), &wakes).is_pending());
        assert_eq!(client.status().running(), 1);
        drop(first);
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        let Poll::Ready(Ok(second)) = poll_native(next.as_mut(), &wakes) else {
            panic!("released capacity did not resume the original admission");
        };
        drop(next);
        assert!(Arc::ptr_eq(&client, &second.lifetime.admission));
        assert_eq!(client.status().running(), 1);
        drop(second);
        assert_eq!(client.status().running(), 0);
    }

    #[cfg(feature = "experimental-h2-async")]
    #[test]
    fn h2_capacity_wait_cancellation_preserves_existing_owner() {
        let manager = bounded_manager();
        let first = native_admit(&manager, &new_cancellation());
        let cancellation = new_cancellation();
        let wakes = Arc::new(WakeCount::default());
        let mut random = FakeRandom::default();
        let mut next =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        assert!(poll_native(next.as_mut(), &wakes).is_pending());
        cancellation.first().cancel();
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        assert!(matches!(
            poll_native(next.as_mut(), &wakes),
            Poll::Ready(Err(H2XmuxError::Cancelled))
        ));
        drop(next);
        assert_eq!(first.lifetime.admission.status().running(), 1);
        assert!(!first.lifetime.admission.status().retired());
    }

    #[cfg(feature = "experimental-h2-async")]
    #[test]
    fn tiered_existing_upload_reselects_without_waiting_for_logical_capacity() {
        let manager = H2XmuxManager::new_with_tiered_async_admission(
            &parse_xmux_json(
                r#"{"maxConcurrency":1,"maxConnections":2,"hMaxRequestTimes":2,"hMaxReusableSecs":0}"#,
            )
            .unwrap(),
            FakeRandom::default(),
            || 1_usize,
            1,
        )
        .unwrap();
        let cancellation = new_cancellation();
        let first = native_admit(&manager, &cancellation);
        let second = native_admit(&manager, &cancellation);
        assert!(!Arc::ptr_eq(
            &first.lifetime.admission,
            &second.lifetime.admission
        ));
        let (initial, continuation) = first
            .begin_reliable_admission_request_with_cancellation(&cancellation)
            .unwrap();
        let continuation = continuation.expect("initial GET must protect its last request");
        assert_eq!(initial.client.status().remaining_requests(), Some(1));
        assert_eq!(initial.client.status().reserved_continuations(), 1);
        assert!(!initial.client.generic_request_available(manager.inner.clock.now(), 1).unwrap());
        let mut upload = Box::pin(first.reserve(vec![1]).unwrap().begin_async(&cancellation));
        let Poll::Ready(Ok((guard, operation))) =
            poll_native(upload.as_mut(), &Arc::new(WakeCount::default()))
        else {
            panic!("existing upload must not wait for unrelated logical sessions to finish");
        };
        drop(upload);
        assert!(Arc::ptr_eq(&guard.request.client, &second.lifetime.admission));
        assert_eq!(first.lifetime.admission.status().running(), 1);
        assert_eq!(second.lifetime.admission.status().running(), 1);
        assert_eq!(second.lifetime.admission.status().inflight_requests(), 1);
        // This uses the module's existing pure exact-ACK helper, not a network claim.
        confirm_packet(guard, operation);
        assert_eq!(second.lifetime.admission.status().inflight_requests(), 0);
        assert_eq!(second.lifetime.admission.status().remaining_requests(), Some(1));
        assert_eq!(initial.client.status().reserved_continuations(), 1);
        assert_eq!(first.status().phase(), PacketUpSessionPhase::Open);
        drop(continuation);
        drop(initial);
        drop(first);
        drop(second);
    }

    #[cfg(feature = "experimental-h2-async")]
    fn tiered_manager(pile_cap: usize) -> H2XmuxManager<usize> {
        H2XmuxManager::new_with_tiered_async_admission(
            &parse_xmux_json(
                r#"{"maxConcurrency":1,"maxConnections":1,"hMaxRequestTimes":0,"hMaxReusableSecs":0}"#,
            )
            .unwrap(),
            FakeRandom::default(),
            || 1,
            pile_cap,
        )
        .unwrap()
    }

    #[cfg(feature = "experimental-h2-async")]
    #[test]
    fn tiered_admission_piles_below_the_pile_cap() {
        let manager = tiered_manager(2);
        let cancellation = new_cancellation();
        let first = native_admit(&manager, &cancellation);
        let mut random = FakeRandom::default();
        let mut next =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        let Poll::Ready(Ok(second)) =
            poll_native(next.as_mut(), &Arc::new(WakeCount::default()))
        else {
            panic!("tiered admission waited although the pile was below the cap");
        };
        drop(next);
        assert!(Arc::ptr_eq(
            &first.lifetime.admission,
            &second.lifetime.admission
        ));
        assert_eq!(first.lifetime.admission.status().running(), 2);
        drop(second);
        assert_eq!(first.lifetime.admission.status().running(), 1);
    }

    #[cfg(feature = "experimental-h2-async")]
    #[test]
    fn tiered_admission_waits_once_the_pile_reaches_the_cap() {
        let manager = tiered_manager(1);
        let cancellation = new_cancellation();
        let first = native_admit(&manager, &cancellation);
        let client = Arc::clone(&first.lifetime.admission);
        let wakes = Arc::new(WakeCount::default());
        let mut random = FakeRandom::default();
        let mut next =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        assert!(poll_native(next.as_mut(), &wakes).is_pending());
        assert_eq!(client.status().running(), 1);
        drop(first);
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        let Poll::Ready(Ok(second)) = poll_native(next.as_mut(), &wakes) else {
            panic!("released capacity did not resume the tiered admission");
        };
        drop(next);
        assert!(Arc::ptr_eq(&client, &second.lifetime.admission));
        assert_eq!(client.status().running(), 1);
        drop(second);
        assert_eq!(client.status().running(), 0);
    }

    #[cfg(feature = "experimental-h2-async")]
    #[test]
    fn tiered_admission_switches_exactly_at_the_pile_cap() {
        let manager = tiered_manager(2);
        let cancellation = new_cancellation();
        let first = native_admit(&manager, &cancellation);
        let client = Arc::clone(&first.lifetime.admission);
        let mut random = FakeRandom::default();
        let mut second =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        let Poll::Ready(Ok(second_lease)) =
            poll_native(second.as_mut(), &Arc::new(WakeCount::default()))
        else {
            panic!("pile below the cap should admit immediately");
        };
        drop(second);
        assert_eq!(client.status().running(), 2);
        let wakes = Arc::new(WakeCount::default());
        let mut third =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        assert!(poll_native(third.as_mut(), &wakes).is_pending());
        drop(first);
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        let Poll::Ready(Ok(third_lease)) = poll_native(third.as_mut(), &wakes) else {
            panic!("capacity freed below the cap did not resume the tiered wait");
        };
        drop(third);
        assert_eq!(client.status().running(), 2);
        drop(second_lease);
        drop(third_lease);
        assert_eq!(client.status().running(), 0);
    }

    #[cfg(feature = "experimental-h2-async")]
    #[test]
    fn tiered_capacity_wait_cancellation_preserves_existing_owner() {
        let manager = tiered_manager(1);
        let first = native_admit(&manager, &new_cancellation());
        let cancellation = new_cancellation();
        let wakes = Arc::new(WakeCount::default());
        let mut random = FakeRandom::default();
        let mut next =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        assert!(poll_native(next.as_mut(), &wakes).is_pending());
        cancellation.first().cancel();
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        assert!(matches!(
            poll_native(next.as_mut(), &wakes),
            Poll::Ready(Err(H2XmuxError::Cancelled))
        ));
        drop(next);
        assert_eq!(first.lifetime.admission.status().running(), 1);
        assert!(!first.lifetime.admission.status().retired());
    }

    #[cfg(feature = "experimental-h2-async")]
    #[test]
    fn request_reselection_obeys_each_managers_capacity_policy() {
        let (shared, _) = native_manager(
            r#"{"maxConcurrency":1,"maxConnections":1,"hMaxRequestTimes":0,"hMaxReusableSecs":0}"#,
        );
        for (manager, bounded) in [(shared, false), (bounded_manager(), true)] {
            let cancellation = new_cancellation();
            let first = native_admit(&manager, &cancellation);
            let client = Arc::clone(&first.lifetime.admission);
            let current = Mutex::new(None);
            let wakes = Arc::new(WakeCount::default());
            let mut request = Box::pin(manager.acquire_request_async(&current, &cancellation));
            let mut polled = poll_native(request.as_mut(), &wakes);
            if bounded {
                assert!(polled.is_pending());
                drop(first);
                assert!(wakes.0.load(Ordering::Acquire) > 0);
                polled = poll_native(request.as_mut(), &wakes);
            } else {
                assert!(polled.is_ready());
                assert_eq!(client.status().running(), 1);
                drop(first);
            }
            let Poll::Ready(Ok(lease)) = polled else {
                panic!("request reselection did not follow its manager policy");
            };
            drop(request);
            assert!(Arc::ptr_eq(&client, &lease.client));
            assert_eq!(client.inflight_requests.load(Ordering::Acquire), 1);
            assert_eq!(client.status().running(), 0);
            drop(lease);
            assert_eq!(client.inflight_requests.load(Ordering::Acquire), 0);
        }
    }

    #[test]
    fn native_admission_precancel_and_creation_wait_cancel_preserve_creator_ownership() {
        let (manager, created) =
            native_manager(r#"{"maxConnections":1,"hMaxRequestTimes":0,"hMaxReusableSecs":0}"#);
        let cancellation = new_cancellation();
        cancellation.first().cancel();
        let mut random = FakeRandom::default();
        let mut future =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        let wakes = Arc::new(WakeCount::default());
        assert!(matches!(
            poll_native(future.as_mut(), &wakes),
            Poll::Ready(Err(H2XmuxError::Cancelled))
        ));
        drop(future);
        assert_eq!(created.load(Ordering::Acquire), 0);

        let _creation = manager
            .reserve_new_client(&mut manager.lock_state().unwrap())
            .unwrap();
        let waiting_cancellation = new_cancellation();
        let mut future = Box::pin(manager.admit_async(
            request_template(),
            &mut random,
            &waiting_cancellation,
        ));
        assert!(poll_native(future.as_mut(), &wakes).is_pending());
        waiting_cancellation.first().cancel();
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        assert!(matches!(
            poll_native(future.as_mut(), &wakes),
            Poll::Ready(Err(H2XmuxError::Cancelled))
        ));
        drop(future);
        assert_eq!(manager.lock_state().unwrap().pending_creations, 1);
        manager.cancel_pending_creation().unwrap();
        assert_eq!(manager.lock_state().unwrap().pending_creations, 0);
        assert_eq!(created.load(Ordering::Acquire), 0);
    }

    #[test]
    fn native_creation_notification_reuses_the_registered_pool_without_lost_wake() {
        let (manager, created) =
            native_manager(r#"{"maxConnections":1,"hMaxRequestTimes":0,"hMaxReusableSecs":0}"#);
        let id = manager
            .reserve_new_client(&mut manager.lock_state().unwrap())
            .unwrap();
        let cancellation = new_cancellation();
        let mut random = FakeRandom::default();
        let wakes = Arc::new(WakeCount::default());
        let mut future =
            Box::pin(manager.admit_async(request_template(), &mut random, &cancellation));
        assert!(poll_native(future.as_mut(), &wakes).is_pending());
        let client = manager
            .materialize_new_client(id, manager.inner.clock.now(), false)
            .unwrap();
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        let Poll::Ready(Ok(session)) = poll_native(future.as_mut(), &wakes) else {
            panic!("registered creation did not wake its waiting admission");
        };
        drop(future);
        assert_eq!(created.load(Ordering::Acquire), 1);
        assert_eq!(manager.lock_state().unwrap().pending_creations, 0);
        assert!(Arc::ptr_eq(&session.lifetime.admission, &client));
        assert_eq!(client.status().running(), 1);
        drop(session);
        assert_eq!(client.status().running(), 0);
    }

    #[test]
    fn native_cap1_continuation_handoff_wakes_the_loser_and_conserves_budget() {
        let (manager, created) =
            native_manager(r#"{"maxConnections":1,"hMaxRequestTimes":2,"hMaxReusableSecs":0}"#);
        let cancellation = new_cancellation();
        let session = native_admit(&manager, &cancellation);
        let (initial, continuation) = session
            .begin_reliable_admission_request_with_cancellation(&cancellation)
            .unwrap();
        let continuation = continuation.expect("finite initial budget was not protected");
        let wakes = Arc::new(WakeCount::default());
        let mut first = Box::pin(session.reserve(vec![1]).unwrap().begin_async(&cancellation));
        let Poll::Ready(Ok((guard, operation))) = poll_native(first.as_mut(), &wakes) else {
            panic!("reserved continuation did not admit one upload");
        };
        drop(first);
        assert_eq!(guard.pool_handle().with_pool(|pool| *pool).unwrap(), 1);
        assert_eq!(initial.client.status().inflight_requests(), 2);
        assert_eq!(initial.client.status().remaining_requests(), Some(0));
        assert_eq!(initial.client.status().reserved_continuations(), 0);

        let mut second = Box::pin(session.reserve(vec![2]).unwrap().begin_async(&cancellation));
        assert!(poll_native(second.as_mut(), &wakes).is_pending());
        assert!(
            session
                .continuation
                .state
                .lock()
                .unwrap()
                .handoff_generation
                .is_some()
        );
        confirm_packet(guard, operation);
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        assert!(matches!(
            poll_native(second.as_mut(), &wakes),
            Poll::Ready(Err(H2XmuxOperationError::Xmux(
                H2XmuxError::ClientUnavailable
            )))
        ));
        drop(second);
        assert_eq!(created.load(Ordering::Acquire), 1);
        assert_eq!(initial.client.status().inflight_requests(), 1);
        assert_eq!(session.status().in_flight(), 0);
        assert_eq!(initial.client.status().running(), 0);
        assert!(
            session
                .continuation
                .state
                .lock()
                .unwrap()
                .handoff_generation
                .is_none()
        );
        drop(continuation);
        assert_eq!(initial.client.status().reserved_continuations(), 0);
        let client = Arc::clone(&initial.client);
        drop(initial);
        assert_eq!(client.status().inflight_requests(), 0);
    }

    #[test]
    fn native_upload_selection_cancel_abandons_operation_without_spending_request_budget() {
        let (manager, _) =
            native_manager(r#"{"maxConnections":1,"hMaxRequestTimes":3,"hMaxReusableSecs":0}"#);
        let cancellation = new_cancellation();
        let session = native_admit(&manager, &cancellation);
        let sibling = native_admit(&manager, &cancellation);
        let selection = session.async_upload_selection.try_lock().unwrap();
        let request_cancellation = new_cancellation();
        let mut future = Box::pin(
            session
                .reserve(vec![1])
                .unwrap()
                .begin_async(&request_cancellation),
        );
        let wakes = Arc::new(WakeCount::default());
        assert!(poll_native(future.as_mut(), &wakes).is_pending());
        request_cancellation.first().cancel();
        assert!(wakes.0.load(Ordering::Acquire) > 0);
        assert!(matches!(
            poll_native(future.as_mut(), &wakes),
            Poll::Ready(Err(H2XmuxOperationError::Xmux(H2XmuxError::Cancelled)))
        ));
        drop(future);
        drop(selection);
        assert_eq!(session.status().in_flight(), 0);
        assert_eq!(session.status().phase(), PacketUpSessionPhase::Failed);
        let client = &session.lifetime.admission;
        assert_eq!(client.status().remaining_requests(), Some(3));
        assert_eq!(client.status().inflight_requests(), 0);
        assert_eq!(client.status().running(), 1);
        assert_eq!(sibling.status().phase(), PacketUpSessionPhase::Open);
        assert!(!sibling.cancellation().is_cancelled());
    }
}

#[test]
fn omitted_and_zero_topology_use_final_v27_right_open_defaults() {
    let mut random = FakeRandom::with_samples([63]);
    let defaults = H2XmuxPolicy::resolve(&parse_xmux_json("{}").unwrap(), &mut random).unwrap();
    assert_eq!(defaults.max_concurrency(), 63);
    assert_eq!(defaults.max_connections(), 3);
    assert_eq!(
        defaults.h_max_request_times,
        SampleRange::new(DEFAULT_MIN_REQUESTS, DEFAULT_MAX_REQUESTS)
    );
    assert_eq!(
        defaults.h_max_reusable_secs,
        SampleRange::new(DEFAULT_MIN_REUSABLE_SECS, DEFAULT_MAX_REUSABLE_SECS)
    );

    let explicit = parse_xmux_json(
        r#"{
            "maxConcurrency":0,
            "maxConnections":0,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
    )
    .unwrap();
    let zero = H2XmuxPolicy::resolve(&explicit, &mut FakeRandom::with_samples([32])).unwrap();
    assert_eq!(zero.max_concurrency(), 32);
    assert_eq!(zero.max_connections(), 3);
    assert_eq!(zero.h_max_request_times, SampleRange::ZERO);
    assert_eq!(zero.h_max_reusable_secs, SampleRange::ZERO);

    let error = H2XmuxPolicy::resolve(
        &parse_xmux_json("{}").unwrap(),
        &mut FakeRandom::with_samples([64]),
    )
    .unwrap_err();
    assert_eq!(error, H2XmuxError::RandomSampleOutOfRange);
}

#[test]
fn automatic_h2_topology_expands_at_threshold_to_three_parent_cap() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager("{}", Arc::clone(&shared), system_clock());

    let mut sessions = (0..32).map(|_| admit(&manager)).collect::<Vec<_>>();
    assert_eq!(manager.status().unwrap().clients().len(), 1);
    assert_eq!(shared.created.load(Ordering::Acquire), 1);

    sessions.push(admit(&manager));
    assert_eq!(manager.status().unwrap().clients().len(), 2);
    sessions.extend((0..31).map(|_| admit(&manager)));
    assert_eq!(manager.status().unwrap().clients().len(), 2);

    sessions.push(admit(&manager));
    assert_eq!(manager.status().unwrap().clients().len(), 3);
    sessions.extend((0..31).map(|_| admit(&manager)));
    sessions.push(admit(&manager));
    assert_eq!(manager.status().unwrap().clients().len(), 3);
    assert_eq!(shared.created.load(Ordering::Acquire), 3);

    drop(sessions);
    assert!(
        manager
            .status()
            .unwrap()
            .clients()
            .iter()
            .all(|client| client.running() == 0)
    );
}

#[test]
fn admission_downlink_counts_one_request_and_pins_its_original_pool() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{"hMaxRequestTimes":2}"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let session = admit(&manager);

    let request = session.begin_admission_request().unwrap();
    request
        .pool_handle()
        .with_pool(|pool| {
            pool.shared.acquisitions.fetch_add(1, Ordering::AcqRel);
        })
        .unwrap();

    let during = manager.status().unwrap();
    assert_eq!(during.clients().len(), 1);
    assert_eq!(during.clients()[0].running(), 1);
    assert_eq!(during.clients()[0].inflight_requests(), 1);
    assert_eq!(during.clients()[0].remaining_requests(), Some(1));
    assert_eq!(shared.acquisitions.load(Ordering::Acquire), 1);

    drop(request);
    let after = manager.status().unwrap();
    assert_eq!(after.clients()[0].running(), 1);
    assert_eq!(after.clients()[0].inflight_requests(), 0);
    assert_eq!(after.clients()[0].remaining_requests(), Some(1));
}

#[test]
fn explicit_zero_concurrency_reuses_one_parent() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConcurrency":0,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let first = admit(&manager);
    let second = admit(&manager);
    let status = manager.status().unwrap();
    assert_eq!(status.clients().len(), 1);
    assert_eq!(status.clients()[0].running(), 2);
    assert_eq!(shared.created.load(Ordering::Acquire), 1);
    drop((first, second));
}

#[test]
fn max_connections_is_a_lazy_hard_cap_instead_of_a_prefill_target() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConcurrency":2,
            "maxConnections":3,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let sessions = (0..7).map(|_| admit(&manager)).collect::<Vec<_>>();
    let status = manager.status().unwrap();
    assert_eq!(status.clients().len(), 3);
    assert_eq!(
        status
            .clients()
            .iter()
            .map(|client| client.running())
            .sum::<usize>(),
        7
    );
    assert_eq!(shared.created.load(Ordering::Acquire), 3);
    drop(sessions);
}

#[test]
fn reuse_limit_removes_future_admission_without_revoking_current_session() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConcurrency":0,
            "cMaxReuseTimes":1,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let first = admit(&manager);
    assert_eq!(manager.active_client_count().unwrap(), 0);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 0);
    drive(&first, 1);
    assert_eq!(shared.created.load(Ordering::Acquire), 1);

    let second = admit(&manager);
    assert_eq!(shared.created.load(Ordering::Acquire), 2);
    drop(first);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 1);
    drop(second);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 2);
}

#[test]
fn retired_parent_counts_against_hard_cap_until_its_last_owner_drops() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConnections":1,
            "cMaxReuseTimes":1,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );

    let first = admit(&manager);
    assert_eq!(manager.active_client_count().unwrap(), 0);
    assert_eq!(manager.status().unwrap().physical_clients(), 1);
    assert_eq!(shared.created.load(Ordering::Acquire), 1);
    assert!(matches!(
        manager.admit(request_template(), &mut FakeRandom::default()),
        Err(H2XmuxError::ClientUnavailable)
    ));
    assert_eq!(shared.created.load(Ordering::Acquire), 1);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 0);

    drop(first);
    assert_eq!(manager.status().unwrap().physical_clients(), 0);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 1);

    let replacement = admit(&manager);
    assert_eq!(manager.status().unwrap().physical_clients(), 1);
    assert_eq!(shared.created.load(Ordering::Acquire), 2);
    drop(replacement);
}

#[test]
fn unowned_expired_parent_drops_before_cap_one_replacement_selection() {
    let shared = Arc::new(FakeTransportState::default());
    let clock = Arc::new(FakeClock::new(Instant::now()));
    let manager = manager(
        r#"{
            "maxConnections":1,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":1
        }"#,
        Arc::clone(&shared),
        clock.clone(),
    );

    let first = admit(&manager);
    drop(first);
    assert_eq!(shared.created.load(Ordering::Acquire), 1);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 0);
    clock.advance(Duration::from_secs(2));

    let replacement = admit(&manager);
    assert_eq!(shared.created.load(Ordering::Acquire), 2);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 1);
    assert_eq!(manager.status().unwrap().physical_clients(), 1);
    drop(replacement);
}

#[test]
fn topology_boundary_matrix_never_exceeds_the_physical_cap() {
    for concurrency in [1usize, 2, 8] {
        for cap in [1usize, 2, 3] {
            let shared = Arc::new(FakeTransportState::default());
            let manager = manager(
                &format!(
                    r#"{{
                        "maxConcurrency":{concurrency},
                        "maxConnections":{cap},
                        "hMaxRequestTimes":0,
                        "hMaxReusableSecs":0
                    }}"#
                ),
                Arc::clone(&shared),
                system_clock(),
            );
            let total = concurrency * cap + cap * 2;
            let sessions = (0..total).map(|_| admit(&manager)).collect::<Vec<_>>();
            let status = manager.status().unwrap();
            assert_eq!(status.clients().len(), cap);
            assert_eq!(status.physical_clients(), cap);
            assert_eq!(shared.created.load(Ordering::Acquire), cap);
            assert_eq!(
                status
                    .clients()
                    .iter()
                    .map(|client| client.running())
                    .sum::<usize>(),
                total
            );
            drop(sessions);
            assert!(
                manager
                    .status()
                    .unwrap()
                    .clients()
                    .iter()
                    .all(|client| client.running() == 0)
            );
            drop(manager);
            assert_eq!(shared.dropped.load(Ordering::Acquire), cap);
        }
    }
}

#[test]
fn concurrent_high_count_admission_is_bounded_and_fully_joined() {
    const WORKERS: usize = 128;
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConcurrency":8,
            "maxConnections":3,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let template = request_template();
    let start = Arc::new(Barrier::new(WORKERS + 1));
    let admitted = Arc::new(Barrier::new(WORKERS + 1));
    let release = Arc::new(Barrier::new(WORKERS + 1));
    let workers = (0..WORKERS)
        .map(|_| {
            let manager = manager.clone();
            let template = Arc::clone(&template);
            let start = Arc::clone(&start);
            let admitted = Arc::clone(&admitted);
            let release = Arc::clone(&release);
            thread::spawn(move || {
                start.wait();
                let session = manager.admit(template, &mut FakeRandom::default()).unwrap();
                admitted.wait();
                release.wait();
                drop(session);
            })
        })
        .collect::<Vec<_>>();

    start.wait();
    admitted.wait();
    let status = manager.status().unwrap();
    assert_eq!(status.physical_clients(), 3);
    assert_eq!(shared.created.load(Ordering::Acquire), 3);
    assert_eq!(
        status
            .clients()
            .iter()
            .map(|client| client.running())
            .sum::<usize>(),
        WORKERS
    );

    release.wait();
    for worker in workers {
        worker.join().unwrap();
    }
    assert!(
        manager
            .status()
            .unwrap()
            .clients()
            .iter()
            .all(|client| client.running() == 0)
    );
    drop(manager);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 3);
}

#[test]
fn repeated_retirement_churn_releases_every_physical_parent() {
    const CYCLES: usize = 64;
    const CAP: usize = 3;
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConnections":3,
            "cMaxReuseTimes":1,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );

    for _ in 0..CYCLES {
        let sessions = (0..CAP).map(|_| admit(&manager)).collect::<Vec<_>>();
        assert_eq!(manager.status().unwrap().physical_clients(), CAP);
        assert!(matches!(
            manager.admit(request_template(), &mut FakeRandom::default()),
            Err(H2XmuxError::ClientUnavailable)
        ));
        drop(sessions);
        assert_eq!(manager.status().unwrap().physical_clients(), 0);
    }

    assert_eq!(shared.created.load(Ordering::Acquire), CYCLES * CAP);
    assert_eq!(shared.dropped.load(Ordering::Acquire), CYCLES * CAP);
    drop(manager);
    assert_eq!(shared.created.load(Ordering::Acquire), CYCLES * CAP);
    assert_eq!(shared.dropped.load(Ordering::Acquire), CYCLES * CAP);
}

#[test]
fn user_random_sampling_runs_outside_the_manager_state_lock() {
    struct BlockingRandom {
        entered: mpsc::Sender<()>,
        release: mpsc::Receiver<()>,
    }

    impl PacketRequestRandom for BlockingRandom {
        fn sample_inclusive(
            &mut self,
            from: i32,
            _to: i32,
        ) -> Result<i32, PacketRequestRandomError> {
            self.entered.send(()).unwrap();
            self.release.recv_timeout(Duration::from_secs(5)).unwrap();
            Ok(from)
        }

        fn tokenish_padding(
            &mut self,
            target_huffman_bytes: usize,
        ) -> Result<String, PacketRequestRandomError> {
            Ok("A".repeat(target_huffman_bytes))
        }
    }

    let shared = Arc::new(FakeTransportState::default());
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let plan = parse_xmux_json(
        r#"{
            "maxConcurrency":1,
            "maxConnections":1,
            "hMaxRequestTimes":"2-4",
            "hMaxReusableSecs":0
        }"#,
    )
    .unwrap();
    let factory_shared = Arc::clone(&shared);
    let manager = H2XmuxManager::with_clock(
        &plan,
        BlockingRandom {
            entered: entered_tx,
            release: release_rx,
        },
        move || FakePool {
            shared: Arc::clone(&factory_shared),
        },
        system_clock(),
    )
    .unwrap();

    let worker_manager = manager.clone();
    let worker = thread::spawn(move || {
        worker_manager.admit(request_template(), &mut FakeRandom::default())
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let observer_manager = manager.clone();
    let (observed_tx, observed_rx) = mpsc::channel();
    let status_worker =
        thread::spawn(move || observed_tx.send(observer_manager.status()).unwrap());
    let status_before_release = observed_rx.recv_timeout(Duration::from_secs(1));
    release_tx.send(()).unwrap();

    let session = worker.join().unwrap().unwrap();
    status_worker.join().unwrap();
    let status = status_before_release
        .expect("manager status blocked behind the user entropy callback")
        .unwrap();
    assert_eq!(status.clients(), []);
    assert_eq!(status.physical_clients(), 0);
    drop(session);
}

#[test]
fn parent_factory_runs_outside_the_manager_state_lock() {
    let shared = Arc::new(FakeTransportState::default());
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let plan = parse_xmux_json(
        r#"{
            "maxConcurrency":1,
            "maxConnections":1,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
    )
    .unwrap();
    let factory_shared = Arc::clone(&shared);
    let manager = H2XmuxManager::with_clock(
        &plan,
        FakeRandom::default(),
        move || {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            factory_shared.created.fetch_add(1, Ordering::AcqRel);
            FakePool {
                shared: Arc::clone(&factory_shared),
            }
        },
        system_clock(),
    )
    .unwrap();

    let worker_manager = manager.clone();
    let worker = thread::spawn(move || {
        worker_manager.admit(request_template(), &mut FakeRandom::default())
    });
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let observer_manager = manager.clone();
    let (observed_tx, observed_rx) = mpsc::channel();
    let status_worker =
        thread::spawn(move || observed_tx.send(observer_manager.status()).unwrap());
    let status_before_release = observed_rx.recv_timeout(Duration::from_secs(1));
    release_tx.send(()).unwrap();

    let session = worker.join().unwrap().unwrap();
    status_worker.join().unwrap();
    let status = status_before_release
        .expect("manager status blocked behind the parent factory")
        .unwrap();
    assert_eq!(status.clients(), []);
    assert_eq!(status.physical_clients(), 0);
    assert_eq!(shared.created.load(Ordering::Acquire), 1);
    drop(session);
}

#[test]
fn parent_factory_panic_is_a_typed_terminal_error() {
    let plan = parse_xmux_json(
        r#"{
            "maxConcurrency":1,
            "maxConnections":1,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
    )
    .unwrap();
    let manager = H2XmuxManager::<FakePool>::with_clock(
        &plan,
        FakeRandom::default(),
        || panic!("injected parent factory panic"),
        system_clock(),
    )
    .unwrap();

    let Err(error) = manager.admit(request_template(), &mut FakeRandom::default()) else {
        panic!("panicking parent factory unexpectedly admitted a session");
    };
    assert_eq!(error, H2XmuxError::FactoryPanicked);
    assert_eq!(manager.status().unwrap().clients(), []);
    assert_eq!(manager.status().unwrap().physical_clients(), 0);
}

#[test]
fn retired_parent_drop_runs_outside_the_manager_state_lock() {
    let shared = Arc::new(FakeTransportState::default());
    let clock = Arc::new(FakeClock::new(Instant::now()));
    let manager = manager(
        r#"{
            "maxConnections":1,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":1
        }"#,
        Arc::clone(&shared),
        clock.clone(),
    );
    let session = admit(&manager);
    drop(session);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 0);

    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    *shared.drop_gate.lock().unwrap() = Some(DropGate {
        entered: entered_tx,
        release: release_rx,
    });
    clock.advance(Duration::from_secs(2));

    let prune_manager = manager.clone();
    let pruner = thread::spawn(move || prune_manager.active_client_count());
    entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();

    let observer_manager = manager.clone();
    let (observed_tx, observed_rx) = mpsc::channel();
    let status_worker =
        thread::spawn(move || observed_tx.send(observer_manager.status()).unwrap());
    let status_before_release = observed_rx.recv_timeout(Duration::from_secs(1));
    release_tx.send(()).unwrap();

    assert_eq!(pruner.join().unwrap().unwrap(), 0);
    status_worker.join().unwrap();
    let status = status_before_release
        .expect("manager status blocked behind parent destruction")
        .unwrap();
    assert_eq!(status.clients(), []);
    assert_eq!(status.physical_clients(), 0);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 1);
}

#[test]
fn request_budget_rotates_client_and_preserves_ack_generation() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConcurrency":0,
            "hMaxRequestTimes":1,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let session = admit(&manager);
    let generation = session.peer_generation();
    drive(&session, 1);
    assert_eq!(manager.peer_capability(), PacketAckCapability::Supported);
    drive(&session, 2);
    assert_eq!(shared.created.load(Ordering::Acquire), 2);
    assert!(generation.same_generation(&manager.peer_generation()));
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Open);
}

#[test]
fn elapsed_parent_lifetime_rotates_lazily_before_the_next_request() {
    let shared = Arc::new(FakeTransportState::default());
    let clock = Arc::new(FakeClock::new(Instant::now()));
    let manager = manager(
        r#"{
            "maxConcurrency":0,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":10
        }"#,
        Arc::clone(&shared),
        clock.clone(),
    );
    let session = admit(&manager);
    clock.advance(Duration::from_secs(11));
    drive(&session, 1);
    assert_eq!(shared.created.load(Ordering::Acquire), 2);
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Open);
}

#[test]
fn dropped_operation_fails_session_and_releases_running_once() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConcurrency":0,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        shared,
        system_clock(),
    );
    let session = admit(&manager);
    drop(session.reserve(vec![1]).unwrap());
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Failed);
    assert_eq!(manager.status().unwrap().clients()[0].running(), 0);
    drop(session);
    assert_eq!(manager.status().unwrap().clients()[0].running(), 0);
}

#[test]
fn concurrent_posts_share_parent_without_holding_pool_lock_across_commit() {
    let shared = Arc::new(FakeTransportState::default());
    *shared.commit_barrier.lock().unwrap() = Some(Arc::new(Barrier::new(2)));
    let manager = manager(
        r#"{
            "maxConcurrency":0,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let session = admit(&manager);
    let first = session.reserve(vec![1]).unwrap();
    let second = session.reserve(vec![2]).unwrap();
    let first = thread::spawn(move || first.drive_planned(&mut FakeRandom::default()).unwrap());
    let second =
        thread::spawn(move || second.drive_planned(&mut FakeRandom::default()).unwrap());
    first.join().unwrap();
    second.join().unwrap();
    assert_eq!(shared.max_active_commits.load(Ordering::Acquire), 2);
    assert_eq!(shared.acquisitions.load(Ordering::Acquire), 2);
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Open);
}

#[test]
fn managers_isolate_ack_generations_while_sessions_share_their_owner() {
    let first_manager = manager(
        r#"{
            "maxConcurrency":0,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::new(FakeTransportState::default()),
        system_clock(),
    );
    let second_manager = manager(
        r#"{
            "maxConcurrency":0,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::new(FakeTransportState::default()),
        system_clock(),
    );
    let first = admit(&first_manager);
    let sibling = admit(&first_manager);
    let other = admit(&second_manager);
    assert!(
        first
            .peer_generation()
            .same_generation(&sibling.peer_generation())
    );
    assert!(
        !first
            .peer_generation()
            .same_generation(&other.peer_generation())
    );
}

#[test]
fn final_v27_h2_omitted_defaults_start_at_32_and_cap_at_three_parents() {
    let policy = H2XmuxPolicy::resolve(
        &parse_xmux_json("{}").unwrap(),
        &mut FakeRandom::with_samples([32]),
    )
    .expect("32 is the inclusive lower bound of the Final-v27 H2 default");

    assert_eq!(policy.max_concurrency(), 32);
    assert_eq!(policy.max_connections(), 3);
}

#[test]
fn final_v27_zero_is_auto_and_negative_is_off_per_topology_field() {
    let auto = H2XmuxPolicy::resolve(
        &parse_xmux_json(r#"{"maxConcurrency":0,"maxConnections":0}"#).unwrap(),
        &mut FakeRandom::with_samples([32]),
    )
    .unwrap();
    assert_eq!(auto.max_concurrency(), 32);
    assert_eq!(auto.max_connections(), 3);

    let off = H2XmuxPolicy::resolve(
        &parse_xmux_json(r#"{"maxConcurrency":-1,"maxConnections":-1}"#).unwrap(),
        &mut FakeRandom::default(),
    )
    .unwrap();
    assert_eq!(off.max_concurrency(), -1);
    assert_eq!(off.max_connections(), -1);
}

#[test]
fn final_v27_h2_low_load_stays_on_one_parent_until_soft_threshold() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConcurrency":2,
            "maxConnections":-1,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );

    let first = admit(&manager);
    let second = admit(&manager);
    assert_eq!(manager.status().unwrap().clients().len(), 1);
    assert_eq!(shared.created.load(Ordering::Acquire), 1);

    let third = admit(&manager);
    assert_eq!(manager.status().unwrap().clients().len(), 2);
    assert_eq!(shared.created.load(Ordering::Acquire), 2);
    drop((first, second, third));
}

#[test]
fn final_v27_dual_positive_is_lazy_and_physical_cap_is_hard() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConcurrency":2,
            "maxConnections":2,
            "hMaxRequestTimes":0,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );

    let first = admit(&manager);
    let second = admit(&manager);
    assert_eq!(manager.status().unwrap().clients().len(), 1);

    let third = admit(&manager);
    let fourth = admit(&manager);
    assert_eq!(manager.status().unwrap().clients().len(), 2);

    let overflow = admit(&manager);
    assert_eq!(manager.status().unwrap().clients().len(), 2);
    assert_eq!(shared.created.load(Ordering::Acquire), 2);
    drop((first, second, third, fourth, overflow));
}

#[test]
fn final_v27_reliable_initial_budget_boundaries_are_conserved() {
    for credits in 1_u64..=3 {
        let shared = Arc::new(FakeTransportState::default());
        let manager = manager(
            &format!(
                r#"{{
                    "maxConnections":1,
                    "hMaxRequestTimes":{credits},
                    "hMaxReusableSecs":0
                }}"#
            ),
            Arc::clone(&shared),
            system_clock(),
        );
        let session = admit(&manager);
        let (initial, continuation) = session.begin_reliable_admission_request().unwrap();
        let expected_reserved = u64::from(credits > 1);

        assert_eq!(
            initial.client.status().remaining_requests(),
            Some(credits - 1)
        );
        assert_eq!(
            initial.client.status().reserved_continuations(),
            expected_reserved
        );
        assert_eq!(continuation.is_some(), credits > 1);
        drop(continuation);
        assert_eq!(initial.client.status().reserved_continuations(), 0);
        assert_eq!(
            initial.client.status().remaining_requests(),
            Some(credits - 1)
        );
        let client = Arc::clone(&initial.client);
        drop(initial);
        assert_eq!(client.status().inflight_requests(), 0);
        drop(session);
        drop(client);
        drop(manager);
        assert_eq!(shared.created.load(Ordering::Acquire), 1);
        assert_eq!(shared.dropped.load(Ordering::Acquire), 1);
    }
}

#[test]
fn final_v27_continuation_owner_release_is_exactly_once() {
    let manager = manager(
        r#"{
            "maxConnections":1,
            "hMaxRequestTimes":3,
            "hMaxReusableSecs":0
        }"#,
        Arc::new(FakeTransportState::default()),
        system_clock(),
    );
    let session = admit(&manager);
    let (initial, continuation) = session.begin_reliable_admission_request().unwrap();
    let mut continuation = continuation.expect("continuation reservation");

    continuation.release();
    continuation.release();
    drop(continuation);
    assert_eq!(initial.client.status().reserved_continuations(), 0);
    assert_eq!(initial.client.status().remaining_requests(), Some(2));

    let generic = session.begin_admission_request().unwrap();
    assert_eq!(initial.client.status().remaining_requests(), Some(1));
    drop(generic);
    drop(initial);
}

#[test]
fn final_v27_stale_owner_cannot_release_a_new_generation() {
    let manager = manager(
        r#"{
            "maxConnections":1,
            "hMaxRequestTimes":4,
            "hMaxReusableSecs":0
        }"#,
        Arc::new(FakeTransportState::default()),
        system_clock(),
    );
    let session = admit(&manager);
    let (first_request, first_owner) = session.begin_reliable_admission_request().unwrap();
    let mut first_owner = first_owner.expect("first continuation reservation");
    let stale_owner = H2XmuxContinuationOwner {
        shared: Arc::clone(&first_owner.shared),
        generation: first_owner.generation,
        client: Arc::clone(&first_owner.client),
        active: true,
    };
    first_owner.release();

    let (second_request, second_owner) = session.begin_reliable_admission_request().unwrap();
    let second_owner = second_owner.expect("second continuation reservation");
    assert_ne!(first_owner.generation, second_owner.generation);
    assert_eq!(first_request.client.status().reserved_continuations(), 1);

    drop(stale_owner);
    assert_eq!(first_request.client.status().reserved_continuations(), 1);
    drop(second_owner);
    assert_eq!(first_request.client.status().reserved_continuations(), 0);
    drop((first_owner, first_request, second_request));
}

#[test]
fn final_v27_session_and_parent_close_reclaim_the_exact_reservation() {
    let manager = manager(
        r#"{
            "maxConnections":1,
            "hMaxRequestTimes":2,
            "hMaxReusableSecs":0
        }"#,
        Arc::new(FakeTransportState::default()),
        system_clock(),
    );
    let session = admit(&manager);
    let (initial, continuation) = session.begin_reliable_admission_request().unwrap();
    let continuation = continuation.expect("continuation reservation");
    initial.client.retire();

    session.close();
    assert_eq!(initial.client.status().reserved_continuations(), 0);
    assert_eq!(initial.client.status().remaining_requests(), Some(1));
    drop(continuation);
    assert_eq!(initial.client.status().reserved_continuations(), 0);
    drop(initial);
    drop(session);
    assert_eq!(manager.active_client_count().unwrap(), 0);
    assert_eq!(manager.status().unwrap().physical_clients(), 0);
}

#[test]
fn final_v27_parent_budget_matrix_preserves_every_continuation() {
    for cap in 1_usize..=3 {
        let shared = Arc::new(FakeTransportState::default());
        let manager = manager(
            &format!(
                r#"{{
                    "maxConnections":{cap},
                    "hMaxRequestTimes":2,
                    "hMaxReusableSecs":0
                }}"#
            ),
            Arc::clone(&shared),
            system_clock(),
        );
        let mut held = Vec::new();
        for _ in 0..cap {
            let session = admit(&manager);
            let (request, owner) = session.begin_reliable_admission_request().unwrap();
            held.push((session, request, owner.expect("continuation reservation")));
        }

        let status = manager.status().unwrap();
        assert_eq!(status.physical_clients(), cap);
        assert_eq!(shared.created.load(Ordering::Acquire), cap);
        assert!(
            status
                .clients()
                .iter()
                .all(|client| client.reserved_continuations() == 1)
        );
        assert!(matches!(
            manager.admit(request_template(), &mut FakeRandom::default()),
            Err(H2XmuxError::ClientUnavailable)
        ));

        for (_, _, owner) in &mut held {
            owner.release();
        }
        let delayed = admit(&manager);
        assert_eq!(shared.created.load(Ordering::Acquire), cap);
        drop(delayed);
        drop(held);
    }
}

#[test]
fn final_v27_close_vs_handoff_race_is_bounded_and_fully_reclaimed() {
    const CYCLES: usize = 64;
    for _ in 0..CYCLES {
        let shared = Arc::new(FakeTransportState::default());
        let manager = manager(
            r#"{
                "maxConnections":1,
                "hMaxRequestTimes":2,
                "hMaxReusableSecs":0
            }"#,
            Arc::clone(&shared),
            system_clock(),
        );
        let session = Arc::new(admit(&manager));
        let (initial, continuation) = session.begin_reliable_admission_request().unwrap();
        let continuation = continuation.expect("continuation reservation");
        let operation = session.reserve(vec![1]).unwrap();
        let start = Arc::new(Barrier::new(3));
        let operation_start = Arc::clone(&start);
        let operation_worker = thread::spawn(move || {
            operation_start.wait();
            operation.drive_planned(&mut FakeRandom::default())
        });
        let closing_session = Arc::clone(&session);
        let close_start = Arc::clone(&start);
        let close_worker = thread::spawn(move || {
            close_start.wait();
            closing_session.close();
        });

        start.wait();
        let _result = operation_worker.join().unwrap();
        close_worker.join().unwrap();
        assert_eq!(shared.created.load(Ordering::Acquire), 1);
        assert_eq!(initial.client.status().reserved_continuations(), 0);
        assert!(matches!(
            initial.client.status().remaining_requests(),
            Some(0 | 1)
        ));
        assert_eq!(initial.client.status().inflight_requests(), 1);
        drop(continuation);
        drop(initial);
        drop(session);
        drop(manager);
        assert_eq!(shared.dropped.load(Ordering::Acquire), 1);
    }
}

#[test]
fn final_v27_high_count_continuation_cleanup_conserves_every_counter() {
    const CYCLES: u64 = 1_024;
    const REQUESTS: u64 = 2_048;
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        &format!(
            r#"{{
                "maxConnections":1,
                "hMaxRequestTimes":{REQUESTS},
                "hMaxReusableSecs":0
            }}"#
        ),
        Arc::clone(&shared),
        system_clock(),
    );

    for _ in 0..CYCLES {
        let session = admit(&manager);
        let (request, owner) = session.begin_reliable_admission_request().unwrap();
        drop(owner.expect("continuation reservation"));
        drop(request);
        drop(session);
    }

    let status = manager.status().unwrap();
    assert_eq!(status.physical_clients(), 1);
    assert_eq!(
        status.clients()[0].remaining_requests(),
        Some(REQUESTS - CYCLES)
    );
    assert_eq!(status.clients()[0].reserved_continuations(), 0);
    assert_eq!(status.clients()[0].inflight_requests(), 0);
    assert_eq!(status.clients()[0].running(), 0);
    drop(manager);
    assert_eq!(shared.created.load(Ordering::Acquire), 1);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 1);
}

#[test]
fn final_v27_cap1_yields_the_reliable_continuation_without_a_second_parent() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConnections":1,
            "hMaxRequestTimes":2,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let session = admit(&manager);
    let (initial, continuation) = session.begin_reliable_admission_request().unwrap();
    let continuation = continuation.expect("finite budget did not protect a continuation");

    drive(&session, 1);

    assert_eq!(shared.created.load(Ordering::Acquire), 1);
    assert_eq!(shared.dropped.load(Ordering::Acquire), 0);
    assert_eq!(initial.client.status().remaining_requests(), Some(0));
    assert_eq!(initial.client.status().reserved_continuations(), 0);
    assert_eq!(initial.client.status().inflight_requests(), 1);
    drop(continuation);
    drop(initial);
}

#[test]
fn final_v27_cap1_concurrent_continuation_yield_has_exactly_one_winner() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConnections":1,
            "hMaxRequestTimes":2,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let session = admit(&manager);
    let (initial, continuation) = session.begin_reliable_admission_request().unwrap();
    let continuation = continuation.expect("finite budget did not protect a continuation");
    let operations = (0..32)
        .map(|byte| session.reserve(vec![byte]).unwrap())
        .collect::<Vec<_>>();
    let barrier = Arc::new(Barrier::new(33));
    let workers = operations
        .into_iter()
        .map(|operation| {
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                operation.drive_planned(&mut FakeRandom::default()).is_ok()
            })
        })
        .collect::<Vec<_>>();

    barrier.wait();
    let winners = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .filter(|won| *won)
        .count();

    assert_eq!(
        winners, 1,
        "continuation yield must have exactly one winner"
    );
    assert_eq!(shared.created.load(Ordering::Acquire), 1);
    assert_eq!(initial.client.status().remaining_requests(), Some(0));
    assert_eq!(initial.client.status().reserved_continuations(), 0);
    assert_eq!(initial.client.status().inflight_requests(), 1);
    drop(continuation);
    drop(initial);
}

#[test]
fn final_v27_multi_parent_preserves_continuation_and_never_builds_a_third() {
    let shared = Arc::new(FakeTransportState::default());
    let manager = manager(
        r#"{
            "maxConnections":2,
            "hMaxRequestTimes":2,
            "hMaxReusableSecs":0
        }"#,
        Arc::clone(&shared),
        system_clock(),
    );
    let session = admit(&manager);
    let (initial, continuation) = session.begin_reliable_admission_request().unwrap();
    let continuation = continuation.expect("finite budget did not protect a continuation");

    drive(&session, 1);
    assert_eq!(shared.created.load(Ordering::Acquire), 2);
    assert_eq!(initial.client.inflight_requests.load(Ordering::Acquire), 1);
    assert_eq!(initial.client.status().reserved_continuations(), 1);

    drive(&session, 2);
    let exhausted = session.reserve(vec![3]).unwrap();
    assert!(exhausted.drive_planned(&mut FakeRandom::default()).is_err());
    assert_eq!(shared.created.load(Ordering::Acquire), 2);
    assert_eq!(initial.client.inflight_requests.load(Ordering::Acquire), 1);
    assert_eq!(initial.client.status().reserved_continuations(), 1);
    drop(continuation);
    assert_eq!(initial.client.status().reserved_continuations(), 0);
    drop(initial);
}

#[test]
fn final_v27_ack_slow_probe_limiter_is_fifo_rate_and_concurrency_bounded() {
    let limiter = Arc::new(H2XmuxAckSlowProbeLimiter::new(
        2,
        Duration::from_millis(250),
    ));
    let base = Instant::now();
    let mut first = limiter.register().unwrap();
    let mut second = limiter.register().unwrap();
    let mut third = limiter.register().unwrap();

    let first_permit = first.try_acquire_at(base).unwrap().unwrap();
    assert!(second.try_acquire_at(base).unwrap().is_none());
    assert!(third.try_acquire_at(base).unwrap().is_none());
    assert!(
        second
            .try_acquire_at(base + Duration::from_millis(249))
            .unwrap()
            .is_none()
    );
    let second_permit = second
        .try_acquire_at(base + Duration::from_millis(250))
        .unwrap()
        .unwrap();
    assert!(
        third
            .try_acquire_at(base + Duration::from_millis(500))
            .unwrap()
            .is_none(),
        "the concurrency limit must hold even when the start gate opens"
    );
    drop(first_permit);
    let third_permit = third
        .try_acquire_at(base + Duration::from_millis(500))
        .unwrap()
        .unwrap();
    assert_eq!(limiter.stats(), (0, 2, 2, 3, 0));
    drop(second_permit);
    drop(third_permit);
    assert_eq!(limiter.stats(), (0, 0, 2, 3, 0));
}

#[test]
fn final_v27_ack_worker_budget_is_hard_and_reclaimed_exactly_once() {
    let budget = Arc::new(H2XmuxAckWorkerBudget::new(2));
    let first = budget.try_acquire().unwrap();
    let second = budget.try_acquire().unwrap();
    assert_eq!(budget.active(), 2);
    assert!(budget.try_acquire().is_none());

    drop(first);
    let replacement = budget.try_acquire().unwrap();
    assert_eq!(budget.active(), 2);
    drop(second);
    drop(replacement);
    assert_eq!(budget.active(), 0);
}

#[test]
fn final_v27_ack_slow_probe_waiter_cancellation_reclaims_fifo_position() {
    let limiter = Arc::new(H2XmuxAckSlowProbeLimiter::new(1, Duration::ZERO));
    let first = limiter.register().unwrap();
    let mut second = limiter.register().unwrap();
    drop(first);

    let permit = second.try_acquire_at(Instant::now()).unwrap().unwrap();
    assert_eq!(limiter.stats(), (0, 1, 1, 1, 1));
    drop(permit);
    assert_eq!(limiter.stats(), (0, 0, 1, 1, 1));
}

#[test]
fn final_v27_ack_slow_probe_budget_is_scoped_to_one_xmux_manager() {
    let first_shared = Arc::new(FakeTransportState::default());
    let first_manager = manager("{}", Arc::clone(&first_shared), system_clock());
    let first = admit(&first_manager);
    let sibling = admit(&first_manager);
    let second_manager = manager(
        "{}",
        Arc::new(FakeTransportState::default()),
        system_clock(),
    );
    let other = admit(&second_manager);

    let first_limiter = first.ack_slow_probe_limiter();
    let sibling_limiter = sibling.ack_slow_probe_limiter();
    let other_limiter = other.ack_slow_probe_limiter();
    assert!(Arc::ptr_eq(&first_limiter, &sibling_limiter));
    assert!(!Arc::ptr_eq(&first_limiter, &other_limiter));
    let first_workers = first.ack_worker_budget();
    let sibling_workers = sibling.ack_worker_budget();
    let other_workers = other.ack_worker_budget();
    assert!(Arc::ptr_eq(&first_workers, &sibling_workers));
    assert!(!Arc::ptr_eq(&first_workers, &other_workers));
}
