// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

// Controlled ownership tests: connection completion and a full body-event
// queue are synchronized independently. No real TCP failure is inferred.
use super::*;

struct DrainFixture {
    ownership: Arc<ParentTaskOwnership>,
    cancellation: ParentCancellation,
    retirement: ParentRetirement,
    commands: mpsc::Sender<ParentCommand>,
    receiver: mpsc::Receiver<ParentCommand>,
    sender: SendRequest<Bytes>,
    body: H2StreamingBody,
}

impl DrainFixture {
    async fn new(connection_result: Result<(), h2::Error>) -> Self {
        let cancellation = ParentCancellation::native(CancellationToken::new());
        let ownership = Arc::new(ParentTaskOwnership::new(Arc::clone(&cancellation.counters)));
        let retirement = ParentRetirement {
            healthy: Arc::new(AtomicBool::new(true)),
            changed: Arc::new(Notify::new()),
            progress: Arc::clone(&ownership.progress),
            close_changed: Arc::new(Notify::new()),
            long_gets: Arc::default(),
            opening: Arc::default(),
        };
        let (commands, receiver) = mpsc::channel(1);
        let (io, _peer) = tokio::io::duplex(64 * 1024);
        let (sender, _connection) = h2::client::handshake(io).await.unwrap();
        let (events, receive) = mpsc::channel(1);
        let (cancel, body_cancelled) = oneshot::channel();
        let control = Arc::new(StreamingBodyControl::new(cancel));
        let body = H2StreamingBody {
            events: receive,
            current: Bytes::new(),
            control: Arc::clone(&control),
            finished: false,
            discard_error: None,
        };
        let (ready, blocked) = oneshot::channel();
        let parent = cancellation.clone();
        ownership.spawn(
            async move {
                // The first event fills the bounded queue. The second event
                // is already owned by this forwarder when the parent exits.
                events
                    .send(StreamingBodyEvent::Data(Bytes::from_static(b"prefix")))
                    .await
                    .unwrap();
                let _ = ready.send(());
                let mut cancelled = body_cancelled;
                if !send_streaming_body_event(
                    &events,
                    StreamingBodyEvent::Data(Bytes::from_static(b"tail")),
                    &mut cancelled,
                    &parent,
                    &control,
                )
                .await
                {
                    return false;
                }
                let _ = send_streaming_body_event(
                    &events,
                    StreamingBodyEvent::End,
                    &mut cancelled,
                    &parent,
                    &control,
                )
                .await;
                false
            },
            1,
            None,
        );
        blocked.await.unwrap();
        let (completed, completion) = oneshot::channel();
        ownership.start_connection(async move {
            let _ = completed.send(());
            connection_result
        });
        completion.await.unwrap();
        Self {
            ownership,
            cancellation,
            retirement,
            commands,
            receiver,
            sender,
            body,
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_clean_connection_completion_drains_owned_response_tail() {
    let mut fixture = DrainFixture::new(Ok(())).await;
    let mut accepting = true;
    let mut driver = Box::pin(drive_parent_commands(
        &mut fixture.receiver,
        (&fixture.cancellation, &fixture.retirement),
        &fixture.ownership,
        &fixture.sender,
        &mut accepting,
    ));
    assert!(
        driver
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "a clean connection must retain the blocked response owner"
    );
    assert!(!fixture.retirement.healthy.load(Ordering::Acquire));
    assert!(fixture.commands.is_closed(), "new admission must be closed");
    let cancellation = H2RequestCancellation::single(CancellationToken::new());
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            fixture
                .body
                .ensure_native(None, &cancellation)
                .await
                .unwrap();
            let mut bytes = [0; 16];
            let count = fixture.body.consume_native(&mut bytes).unwrap().unwrap();
            if count == 0 {
                break;
            }
            received.extend_from_slice(&bytes[..count]);
        }
        assert!(driver.await);
    })
    .await
    .unwrap();
    assert_eq!(received, b"prefixtail");
    let report = fixture.ownership.take_report();
    assert!(matches!(report.connection_result, Some(Ok(()))));
    assert_eq!(report.requests_joined, 1);
    assert!(report.request_join_errors.is_empty());
    assert_eq!(
        fixture
            .cancellation
            .counters
            .request_tasks_returned
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        fixture
            .cancellation
            .counters
            .request_tasks_cancelled_joined
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_clean_completion_drain_remains_cancellable_when_queue_is_full() {
    let mut fixture = DrainFixture::new(Ok(())).await;
    let mut accepting = true;
    let mut driver = Box::pin(drive_parent_commands(
        &mut fixture.receiver,
        (&fixture.cancellation, &fixture.retirement),
        &fixture.ownership,
        &fixture.sender,
        &mut accepting,
    ));
    assert!(
        driver
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    fixture.cancellation.token.cancel();
    assert!(
        !tokio::time::timeout(Duration::from_secs(1), driver)
            .await
            .unwrap()
    );
    fixture.ownership.cleanup().await;
    assert!(fixture.ownership.take_report().parent_cancelled);
    assert!(fixture.ownership.requests_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn native_connection_failure_keeps_abort_path() {
    let mut fixture = DrainFixture::new(Err(h2::Reason::INTERNAL_ERROR.into())).await;
    let mut accepting = true;
    assert!(
        !tokio::time::timeout(
            Duration::from_secs(1),
            drive_parent_commands(
                &mut fixture.receiver,
                (&fixture.cancellation, &fixture.retirement),
                &fixture.ownership,
                &fixture.sender,
                &mut accepting,
            )
        )
        .await
        .unwrap()
    );
    fixture.ownership.cleanup().await;
    let report = fixture.ownership.take_report();
    let error = report.connection_result.unwrap().unwrap_err();
    assert_eq!(error.reason(), Some(h2::Reason::INTERNAL_ERROR));
    assert!(fixture.ownership.requests_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn native_completion_drain_keeps_the_original_body_deadline() {
    let mut fixture = DrainFixture::new(Ok(())).await;
    let mut accepting = true;
    let mut driver = Box::pin(drive_parent_commands(
        &mut fixture.receiver,
        (&fixture.cancellation, &fixture.retirement),
        &fixture.ownership,
        &fixture.sender,
        &mut accepting,
    ));
    assert!(
        driver
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    let cancellation = H2RequestCancellation::single(CancellationToken::new());
    assert_eq!(
        fixture
            .body
            .ensure_native(Some(Instant::now()), &cancellation)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::TimedOut
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), driver)
            .await
            .unwrap()
    );
    let report = fixture.ownership.take_report();
    assert!(!report.parent_cancelled);
    assert_eq!(report.requests_joined, 1);
    assert!(report.request_join_errors.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn native_body_channel_close_without_end_delivers_tail_then_unexpected_eof() {
    let (events, receive) = mpsc::channel(1);
    let (cancel, _cancelled) = oneshot::channel();
    let mut body = H2StreamingBody {
        events: receive,
        current: Bytes::new(),
        control: Arc::new(StreamingBodyControl::new(cancel)),
        finished: false,
        discard_error: None,
    };
    events
        .send(StreamingBodyEvent::Data(Bytes::from_static(b"tail")))
        .await
        .unwrap();
    drop(events);
    let cancellation = H2RequestCancellation::single(CancellationToken::new());
    body.ensure_native(None, &cancellation).await.unwrap();
    let mut bytes = [0; 8];
    assert_eq!(body.consume_native(&mut bytes).unwrap(), Some(4));
    assert_eq!(&bytes[..4], b"tail");
    assert_eq!(
        body.ensure_native(None, &cancellation)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
}
