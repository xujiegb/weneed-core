// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Original stream entry deadlines bound capacity admission without network I/O.
use super::*;

const SHORT: Duration = Duration::from_millis(40);
const OBSERVE_AFTER: Duration = Duration::from_millis(80);
const LONG: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug)]
enum Entry {
    Stage,
    Upload,
    Pair,
}

#[derive(Clone, Copy, Debug)]
enum End {
    HeaderWithoutOuter,
    HeaderBeforeOuter,
    OuterBeforeHeader,
    CancelAtExpiredHeader,
}

struct Saturated {
    pool: NativeH2ParentPool,
    parent: NativeParent,
    receiver: mpsc::Receiver<ParentCommand>,
    lease: Option<StreamParentLease>,
}

fn saturated() -> Saturated {
    let registry = NativeH2ParentRegistry::new(tokio::runtime::Handle::current());
    registry.close_admission();
    let (servers, _server_receipts) = mpsc::unbounded_channel();
    let pool = NativeH2ParentPool::with_connector(
        NativeConnector::Duplex(servers),
        CancellationToken::new(),
        registry.clone(),
        Some(StreamXmuxTopology {
            max_concurrency: 1,
            max_connections: 1,
            saturation: StreamSaturation::BoundedWait,
        }),
    );
    let context = ParentCancellation::native(CancellationToken::new());
    let ownership = Arc::new(ParentTaskOwnership::with_progress(
        context.counters.clone(),
        Arc::clone(&registry.inner.changed),
    ));
    let (commands, receiver) = mpsc::channel(DEFAULT_COMMAND_CAPACITY);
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
    let lease = StreamParentLease::acquire(&parent, &pool.inner.changed);
    pool.inner
        .selection
        .lock()
        .unwrap()
        .parents
        .push(parent.clone());
    Saturated {
        pool,
        parent,
        receiver,
        lease: Some(lease),
    }
}

fn request(method: Method) -> Request<()> {
    Request::builder()
        .method(method)
        .uri("https://example.com/header-capacity-control")
        .body(())
        .unwrap()
}

fn entry_future(
    pool: &NativeH2ParentPool,
    entry: Entry,
    header: Duration,
    cancellation: H2RequestCancellation,
    outer: Option<Instant>,
) -> Pin<Box<dyn Future<Output = Result<(), PacketPreflightFailure>> + Send + '_>> {
    Box::pin(async move {
        match entry {
            Entry::Stage => pool
                .stage_streaming_request(
                    PacketParent::Existing,
                    request(Method::GET),
                    header,
                    cancellation,
                    outer,
                )
                .await
                .map(|_| ()),
            Entry::Upload => pool
                .open_streaming_upload_request(
                    PacketParent::Existing,
                    request(Method::POST),
                    header,
                    cancellation,
                    outer,
                )
                .await
                .map(|_| ()),
            Entry::Pair => pool
                .open_streaming_pair(
                    PacketParent::Existing,
                    H2AsyncStreamingPairRequest {
                        upload_request: request(Method::POST),
                        download_request: request(Method::GET),
                        header_timeout: header,
                        upload_cancellation: cancellation.clone(),
                        download_cancellation: cancellation,
                        outer_deadline: outer,
                    },
                )
                .await
                .map(|_| ()),
        }
    })
}

async fn entry_deadline_controls(entry: Entry) {
    for end in [
        End::HeaderWithoutOuter,
        End::HeaderBeforeOuter,
        End::OuterBeforeHeader,
        End::CancelAtExpiredHeader,
    ] {
        let mut fixture = saturated();
        let token = CancellationToken::new();
        let cancellation = H2RequestCancellation::single(token.clone());
        let began = Instant::now();
        let (header, outer) = match end {
            End::HeaderBeforeOuter => (SHORT, Some(began + LONG)),
            End::OuterBeforeHeader => (LONG, Some(began + SHORT)),
            End::HeaderWithoutOuter | End::CancelAtExpiredHeader => (SHORT, None),
        };
        let mut waiting = entry_future(&fixture.pool, entry, header, cancellation, outer);
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending(), "{entry:?}/{end:?}");
            Poll::Ready(())
        })
        .await;
        // Advance real monotonic time while Tokio services the ORIGINAL sleep.
        // This is only a fixture observation delay; no product timer is changed.
        tokio::time::sleep(OBSERVE_AFTER).await;
        assert!(
            began.elapsed() < LONG,
            "fixture exceeded its distant comparison deadline"
        );
        if matches!(end, End::CancelAtExpiredHeader) {
            token.cancel();
        }
        let outcome = waiting
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        if matches!(end, End::CancelAtExpiredHeader) {
            assert!(
                matches!(outcome, Poll::Ready(Err(PacketPreflightFailure::Cancelled))),
                "cancellation must beat the co-ready deadline: {entry:?}"
            );
        } else {
            assert!(
                matches!(
                    outcome,
                    Poll::Ready(Err(PacketPreflightFailure::Unavailable))
                ),
                "original earliest deadline did not end capacity wait: {entry:?}/{end:?}"
            );
        }
        drop(waiting);
        assert!(matches!(
            fixture.receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert_eq!(fixture.parent.leases.load(Ordering::Acquire), 1);
        assert_eq!(
            fixture.pool.inner.registry.snapshot().parent_tasks_started,
            0
        );
        drop(fixture.lease.take());
        assert_eq!(fixture.parent.leases.load(Ordering::Acquire), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn stage_capacity_wait_uses_original_earliest_deadline() {
    entry_deadline_controls(Entry::Stage).await;
}

#[tokio::test(flavor = "current_thread")]
async fn upload_capacity_wait_uses_original_earliest_deadline() {
    entry_deadline_controls(Entry::Upload).await;
}

#[tokio::test(flavor = "current_thread")]
async fn pair_capacity_wait_uses_original_earliest_deadline() {
    entry_deadline_controls(Entry::Pair).await;
}

#[tokio::test(flavor = "current_thread")]
async fn pair_keeps_its_later_get_deadline_after_capacity_admission() {
    let mut fixture = saturated();
    let cancellation = H2RequestCancellation::single(CancellationToken::new());
    let began = Instant::now();
    let outer = began + LONG + LONG;
    let mut waiting = Box::pin(fixture.pool.open_streaming_pair(
        PacketParent::Existing,
        H2AsyncStreamingPairRequest {
            upload_request: request(Method::POST),
            download_request: request(Method::GET),
            header_timeout: LONG,
            upload_cancellation: cancellation.clone(),
            download_cancellation: cancellation,
            outer_deadline: Some(outer),
        },
    ));
    std::future::poll_fn(|cx| {
        assert!(waiting.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let first_poll_completed = Instant::now();
    tokio::time::sleep(OBSERVE_AFTER).await;
    drop(fixture.lease.take());
    let Poll::Ready(Ok((upload, post, get))) = waiting
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("released capacity did not admit the original stream pair");
    };
    drop(waiting);
    let first = fixture.receiver.try_recv().unwrap();
    let second = fixture.receiver.try_recv().unwrap();
    let ParentCommand::StreamingPair(pair) = &first else {
        panic!("expected original streaming pair command");
    };
    let upload_deadline = pair.upload.header_deadline;
    let download_deadline = pair.download.header_deadline;
    assert!(upload_deadline >= began + LONG && upload_deadline <= first_poll_completed + LONG);
    assert!(download_deadline > upload_deadline && download_deadline <= outer);
    assert!(
        matches!(&second, ParentCommand::StreamingPairRequestSlot { deadline }
        if *deadline == download_deadline)
    );
    first.reject_unstarted();
    second.reject_unstarted();
    drop((upload, post, get));
    assert_eq!(fixture.parent.leases.load(Ordering::Acquire), 0);
    assert_eq!(
        fixture.pool.inner.registry.snapshot().parent_tasks_started,
        0
    );
    assert!(matches!(
        fixture.receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}
