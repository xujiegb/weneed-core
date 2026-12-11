// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Deterministic stream-xmux selection and lease tests (user decision
//! 2026-09-18: Go-parity parent spreading for stream-one/stream-up;
//! saturation semantics A = soft overflow; topology defaults resolve at
//! the client wiring via `H2XmuxPolicy::resolve`, default H2 automatic
//! policy rand(32,64)/3).
use super::*;

fn topology(max_concurrency: i32, max_connections: i32) -> StreamXmuxTopology {
    StreamXmuxTopology {
        max_concurrency,
        max_connections,
        saturation: StreamSaturation::SoftOverflow,
    }
}
fn topology_bounded_wait(max_concurrency: i32, max_connections: i32) -> StreamXmuxTopology {
    StreamXmuxTopology {
        max_concurrency,
        max_connections,
        saturation: StreamSaturation::BoundedWait,
    }
}

#[test]
fn empty_set_creates_first_parent_then_waits_for_inflight_creation() {
    assert_eq!(stream_pick(&[], topology(32, 3), false, 0), StreamPick::Create);
    assert_eq!(stream_pick(&[], topology(32, 3), true, 0), StreamPick::Wait);
}

#[test]
fn under_threshold_leases_least_loaded_without_expansion() {
    assert_eq!(
        stream_pick(&[2, 1], topology(32, 3), false, 0),
        StreamPick::Lease(1)
    );
    // Ties rotate by cursor.
    assert_eq!(
        stream_pick(&[1, 1], topology(32, 3), false, 0),
        StreamPick::Lease(0)
    );
    assert_eq!(
        stream_pick(&[1, 1], topology(32, 3), false, 1),
        StreamPick::Lease(1)
    );
    assert_eq!(
        stream_pick(&[1, 1], topology(32, 3), false, 2),
        StreamPick::Lease(0)
    );
}

#[test]
fn saturated_everywhere_expands_until_hard_cap_then_soft_overflows() {
    // Every healthy parent at/above the sampled threshold, cap open.
    assert_eq!(stream_pick(&[32, 40], topology(32, 3), false, 0), StreamPick::Create);
    // At the hard cap: Go soft overflow onto the least loaded parent.
    assert_eq!(
        stream_pick(&[32, 40, 35], topology(32, 3), false, 0),
        StreamPick::Lease(0)
    );
    // A creation already in flight suppresses duplicate expansion; with
    // parents present the admission still soft-overflows (no queueing).
    assert_eq!(
        stream_pick(&[32], topology(32, 3), true, 0),
        StreamPick::Lease(0)
    );
}

#[test]
fn threshold_boundary_is_exclusive() {
    // leases == sampled threshold already counts as saturated (Go: running
    // >= maxConcurrency triggers expansion).
    assert_eq!(stream_pick(&[31], topology(32, 3), false, 0), StreamPick::Lease(0));
    assert_eq!(stream_pick(&[32], topology(32, 3), false, 0), StreamPick::Create);
}

#[test]
fn explicit_cap_one_degenerates_to_single_parent_reuse() {
    // maxConnections=1: never expands; the single healthy parent is reused
    // regardless of load (former single-current behavior preserved).
    assert_eq!(stream_pick(&[0], topology(32, 1), false, 0), StreamPick::Lease(0));
    assert_eq!(stream_pick(&[999], topology(32, 1), false, 0), StreamPick::Lease(0));
    assert_eq!(stream_pick(&[], topology(32, 1), false, 0), StreamPick::Create);
}

#[test]
fn non_positive_convention_edges_mirror_packet_manager() {
    // A non-positive concurrency value reaching the pool mirrors the packet
    // manager conversion: no threshold at all, so the existing parent set
    // is always leased and never expands on load.
    for max_concurrency in [0, -1] {
        assert_eq!(
            stream_pick(&[5, 9], topology(max_concurrency, 3), false, 0),
            StreamPick::Lease(0)
        );
    }
    // A non-positive cap mirrors physical_cap_full's conversion failure:
    // never full, so saturation keeps expanding.
    assert_eq!(stream_pick(&[32, 32], topology(32, -1), false, 0), StreamPick::Create);
}

#[test]
fn bounded_wait_at_cap_with_all_saturated_waits_instead_of_piling() {
    // Semantics B: at the hard cap with every parent saturated, wait for a
    // lease slot instead of the A-style soft overflow pile-on.
    assert_eq!(
        stream_pick(&[999], topology_bounded_wait(32, 1), false, 0),
        StreamPick::Wait
    );
    assert_eq!(
        stream_pick(&[32, 40], topology_bounded_wait(32, 2), false, 0),
        StreamPick::Wait
    );
    // A semantics at the same snapshots piles onto the least loaded.
    assert_eq!(
        stream_pick(&[999], topology(32, 1), false, 0),
        StreamPick::Lease(0)
    );
}

#[test]
fn bounded_wait_still_expands_below_cap_and_waits_without_parents() {
    // Below the hard cap, expansion is unchanged under semantics B.
    assert_eq!(
        stream_pick(&[32], topology_bounded_wait(32, 3), false, 0),
        StreamPick::Create
    );
    // No healthy parents + creation in flight: Wait under both semantics.
    assert_eq!(stream_pick(&[], topology_bounded_wait(32, 3), true, 0), StreamPick::Wait);
    // Under-threshold leases are leased normally under semantics B.
    assert_eq!(
        stream_pick(&[1, 2], topology_bounded_wait(32, 2), false, 0),
        StreamPick::Lease(0)
    );
}

fn test_parent() -> NativeParent {
    let context = ParentCancellation::native(CancellationToken::new());
    let ownership = Arc::new(ParentTaskOwnership::new(context.counters.clone()));
    let (commands, _receiver) = mpsc::channel(DEFAULT_COMMAND_CAPACITY);
    NativeParent {
        handle: ParentHandle {
            commands,
            healthy: Arc::new(AtomicBool::new(true)),
            cancellation: context.token.clone(),
            tls_guard: Arc::new(std::sync::OnceLock::new()),
        },
        ownership,
        leases: Arc::default(),
    }
}

#[test]
fn lease_accounts_at_admission_and_releases_exactly_once_at_last_drop() {
    let parent = test_parent();
    let changed = Arc::new(Notify::new());
    let lease = StreamParentLease::acquire(&parent, &changed);
    assert_eq!(parent.leases.load(Ordering::Acquire), 1);
    let clone = lease.clone();
    drop(lease);
    assert_eq!(parent.leases.load(Ordering::Acquire), 1);
    drop(clone);
    assert_eq!(parent.leases.load(Ordering::Acquire), 0);
}

#[derive(Default)]
struct RetirementWake(std::sync::atomic::AtomicUsize);

impl std::task::Wake for RetirementWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::AcqRel);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn bounded_wait_rechecks_retired_parent_without_releasing_its_lease() {
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    // A rechecked empty pool attempts creation, which this gate rejects before
    // spawning or dialing. The control exercises the actual selector future.
    registry.close_admission();
    let (servers, _server_receipts) = mpsc::unbounded_channel();
    let pool = NativeH2ParentPool::with_connector(
        NativeConnector::Duplex(servers),
        CancellationToken::new(),
        registry.clone(),
        Some(topology_bounded_wait(1, 1)),
    );
    let context = ParentCancellation::native(CancellationToken::new());
    let ownership = Arc::new(ParentTaskOwnership::with_progress(
        context.counters.clone(),
        Arc::clone(&registry.inner.changed),
    ));
    let (commands, _receiver) = mpsc::channel(DEFAULT_COMMAND_CAPACITY);
    let parent = NativeParent {
        handle: ParentHandle {
            commands,
            healthy: Arc::new(AtomicBool::new(true)),
            cancellation: context.token.clone(),
            tls_guard: Arc::new(std::sync::OnceLock::new()),
        },
        ownership,
        leases: Arc::default(),
    };
    let held = StreamParentLease::acquire(&parent, &pool.inner.changed);
    pool.inner.selection.lock().unwrap().parents.push(parent.clone());
    let retirement = ParentRetirement {
        healthy: Arc::clone(&parent.handle.healthy),
        changed: Arc::default(),
        progress: Arc::clone(&parent.ownership.progress),
        close_changed: Arc::default(),
        long_gets: Arc::default(),
        opening: Arc::default(),
    };
    let cancellation = H2RequestCancellation::single(CancellationToken::new());
    let mut waiting = Box::pin(pool.select_stream_xmux(
        PacketParent::Existing,
        &cancellation,
        None,
    ));
    let wakes = Arc::new(RetirementWake::default());
    let task_waker = std::task::Waker::from(Arc::clone(&wakes));
    let mut task = std::task::Context::from_waker(&task_waker);
    assert!(waiting.as_mut().poll(&mut task).is_pending());
    let before = wakes.0.load(Ordering::Acquire);
    retirement.retire();
    assert!(wakes.0.load(Ordering::Acquire) > before);
    assert_eq!(parent.leases.load(Ordering::Acquire), 1);
    assert!(matches!(
        waiting.as_mut().poll(&mut task),
        Poll::Ready(Err(PacketPreflightFailure::Unavailable))
    ));
    drop(waiting);
    let state = pool.inner.selection.lock().unwrap();
    assert!(state.parents.is_empty());
    assert!(!state.creating);
    drop(state);
    assert_eq!(registry.snapshot().parent_tasks_started, 0);
    drop(held);
    assert_eq!(parent.leases.load(Ordering::Acquire), 0);
}
