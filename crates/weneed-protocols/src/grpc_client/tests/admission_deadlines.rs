// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real parent/stream admission and local deadlines for persistent RPC owners.
//! The controls retain the production pool and the shared real TCP/H2 server.
use super::*;
use crate::grpc_client::lazy::GrpcClientIo;
use crate::grpc_transport::GrpcDeadlineHandle;

fn expired_local_deadline() -> Instant {
    Instant::now()
        .checked_sub(Duration::from_millis(1))
        .expect("the monotonic test clock must represent an already expired deadline")
}

fn single_stream_pool(server: &Server, rpc_timeout: Option<Duration>) -> GrpcClientPool {
    make_pool(
        connector(server.address),
        GrpcCorePolicy {
            rpc_timeout,
            max_connections: 1,
            max_streams_per_connection: 1,
            ..GrpcCorePolicy::strict()
        },
    )
}

fn persistent_io(
    pool: &GrpcClientPool,
    establishment: Instant,
    cancellation: CancellationToken,
    facts: Arc<RawSessionFacts>,
    deadlines: GrpcDeadlineHandle,
) -> GrpcClientIo {
    GrpcClientIo::new(pool.clone(), establishment, cancellation, facts, deadlines)
}

async fn finish_io(mut io: GrpcClientIo, rpc: Rpc, expected: &[u8], remaining: &[u8]) {
    let expected = expected.to_vec();
    let mut peer = rpc.stream();
    let responding = tokio::spawn(async move {
        let mut actual = Vec::new();
        peer.read_to_end(&mut actual).await.unwrap();
        assert_eq!(actual, expected);
        peer.write_all(b"lazy-response").await.unwrap();
        peer.shutdown().await.unwrap();
    });
    io.write_all(remaining).await.unwrap();
    io.shutdown().await.unwrap();
    let mut response = Vec::new();
    io.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"lazy-response");
    responding.await.unwrap();
}

fn assert_no_rpc_owners(snapshot: GrpcClientSnapshot) {
    assert_joined(snapshot);
    assert_eq!(snapshot.pending_stream_reservations, 0, "{snapshot:?}");
    assert_eq!(snapshot.buffered_wire_and_data_bytes, 0, "{snapshot:?}");
    assert_eq!(snapshot.parent_task_panics, 0, "{snapshot:?}");
}

#[tokio::test]
async fn lazy_write_admission_local_timeout_clear_retains_one_opening_and_exact_payload() {
    bounded(async {
        let mut server = Server::new().await;
        let pool = single_stream_pool(&server, None);
        let holder = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let holder_rpc = server.request().await;
        let deadlines = GrpcDeadlineHandle::default();
        let observations = facts();
        let mut io = persistent_io(
            &pool,
            Instant::now() + BOUND,
            CancellationToken::new(),
            Arc::clone(&observations),
            deadlines.clone(),
        );
        let (pending, observed) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            let result = observed_pending(io.write_all(b"queued-once"), pending).await;
            (io, result)
        });
        observed.await.unwrap();
        assert_eq!(pool.snapshot().pending_admission, 1);
        deadlines.set_write_deadline(Some(expired_local_deadline()));
        let (mut io, result) = waiting.await.unwrap();
        let error = result.unwrap_err();
        assert!(matches!(
            typed_error(&error),
            GrpcIoError::LocalWriteDeadline
        ));
        assert_eq!(
            pool.snapshot().pending_admission,
            1,
            "local timeout dropped opening"
        );
        assert_eq!(pool.snapshot().streams_opened, 1);
        deadlines.set_write_deadline(None);
        // 反向对照：读期限不能使等待准入的写操作失败。
        deadlines.set_read_deadline(Some(expired_local_deadline()));
        let (pending, observed) = oneshot::channel();
        let resumed = tokio::spawn(async move {
            let result = observed_pending(io.write_all(b"queued-once"), pending).await;
            (io, result)
        });
        observed.await.unwrap();
        exchange(holder, holder_rpc, b"unaffected-holder").await;
        let rpc = server.request().await;
        // 收到响应 HEADERS 前，写侧仍可完成请求消息的接受。
        let (io, result) = resumed.await.unwrap();
        result.unwrap();
        deadlines.set_read_deadline(None);
        finish_io(io, rpc, b"queued-once", b"").await;
        assert_eq!(pool.snapshot().streams_opened, 2);
        assert_eq!(pool.snapshot().h2_connections_created, 1);
        assert_eq!(server.counters.requests.load(Ordering::Acquire), 2);
        assert_eq!(observations.snapshot().grpc_parent_generation, Some(1));
        assert_no_rpc_owners(pool.shutdown().await);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn lazy_read_admission_local_timeout_clear_keeps_opening_and_write_deadline_independent() {
    bounded(async {
        let mut server = Server::new().await;
        let pool = single_stream_pool(&server, None);
        let holder = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let holder_rpc = server.request().await;
        let deadlines = GrpcDeadlineHandle::default();
        let mut io = persistent_io(
            &pool,
            Instant::now() + BOUND,
            CancellationToken::new(),
            facts(),
            deadlines.clone(),
        );
        let (pending, observed) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            let result = observed_pending(io.read_u8(), pending).await;
            (io, result)
        });
        observed.await.unwrap();
        deadlines.set_read_deadline(Some(expired_local_deadline()));
        let (mut io, result) = waiting.await.unwrap();
        assert!(matches!(
            typed_error(&result.unwrap_err()),
            GrpcIoError::LocalReadDeadline
        ));
        assert_eq!(pool.snapshot().pending_admission, 1);
        deadlines.set_read_deadline(None);
        deadlines.set_write_deadline(Some(expired_local_deadline()));
        let (pending, observed) = oneshot::channel();
        let resumed = tokio::spawn(async move {
            let result = observed_pending(io.read_u8(), pending).await;
            (io, result)
        });
        observed.await.unwrap();
        exchange(holder, holder_rpc, b"unaffected-holder").await;
        let mut peer = server.request().await.stream();
        peer.write_all(b"R").await.unwrap();
        peer.shutdown().await.unwrap();
        let (mut io, result) = resumed.await.unwrap();
        assert_eq!(result.unwrap(), b'R');
        let mut suffix = Vec::new();
        io.read_to_end(&mut suffix).await.unwrap();
        assert_eq!(suffix, [] as [u8; 0]);
        deadlines.set_write_deadline(None);
        io.shutdown().await.unwrap();
        drop((io, peer));
        assert_eq!(pool.snapshot().streams_opened, 2);
        assert_eq!(pool.snapshot().h2_connections_created, 1);
        assert_no_rpc_owners(pool.shutdown().await);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn admission_deadline_update_clear_retires_old_timer_without_cancelling_opening() {
    bounded(async {
        let mut server = Server::new().await;
        let pool = single_stream_pool(&server, None);
        let holder = pool
            .open(Instant::now() + BOUND, &CancellationToken::new())
            .await
            .unwrap();
        let holder_rpc = server.request().await;
        let deadlines = GrpcDeadlineHandle::default();
        let mut io = persistent_io(
            &pool,
            Instant::now() + BOUND,
            CancellationToken::new(),
            facts(),
            deadlines.clone(),
        );
        let (pending, observed) = oneshot::channel();
        let waiting = tokio::spawn(async move {
            let result = observed_pending(io.write_all(b"after-clear"), pending).await;
            (io, result)
        });
        observed.await.unwrap();
        deadlines.set_write_deadline(Some(Instant::now() + Duration::from_millis(70)));
        tokio::time::sleep(Duration::from_millis(20)).await;
        deadlines.set_write_deadline(Some(Instant::now() + Duration::from_millis(150)));
        tokio::time::sleep(Duration::from_millis(20)).await;
        deadlines.set_write_deadline(None);
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert!(!waiting.is_finished(), "已清除的旧局部计时器仍终结了操作");
        assert_eq!(pool.snapshot().pending_admission, 1);
        exchange(holder, holder_rpc, b"holder-through-update-clear").await;
        let rpc = server.request().await;
        let (io, result) = waiting.await.unwrap();
        result.unwrap();
        finish_io(io, rpc, b"after-clear", b"").await;
        assert_eq!(pool.snapshot().streams_opened, 2);
        assert_no_rpc_owners(pool.shutdown().await);
        server.close().await;
    })
    .await;
}

#[tokio::test]
async fn local_admission_timeout_clear_never_refreshes_original_establishment_or_rpc_budget() {
    bounded(async {
        for total_rpc in [false, true] {
            const ORIGINAL: Duration = Duration::from_millis(300);
            let mut server = Server::new().await;
            let pool = single_stream_pool(&server, total_rpc.then_some(ORIGINAL));
            let holder = pool
                .open(Instant::now() + BOUND, &CancellationToken::new())
                .await
                .unwrap();
            let holder_rpc = server.request().await;
            let deadlines = GrpcDeadlineHandle::default();
            let began = Instant::now();
            let establishment = if total_rpc {
                began + BOUND
            } else {
                began + ORIGINAL
            };
            let mut io = persistent_io(
                &pool,
                establishment,
                CancellationToken::new(),
                facts(),
                deadlines.clone(),
            );
            let (pending, observed) = oneshot::channel();
            let waiting = tokio::spawn(async move {
                let result = observed_pending(io.write_all(b"never-admitted"), pending).await;
                (io, result)
            });
            observed.await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            deadlines.set_write_deadline(Some(expired_local_deadline()));
            let (mut io, result) = waiting.await.unwrap();
            assert!(matches!(
                typed_error(&result.unwrap_err()),
                GrpcIoError::LocalWriteDeadline
            ));
            tokio::time::sleep(Duration::from_millis(80)).await;
            deadlines.set_write_deadline(None);
            let error = io.write_all(b"never-admitted").await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(
                began.elapsed() <= ORIGINAL + Duration::from_millis(50),
                "清除局部期限重启了原预算"
            );
            deadlines.set_write_deadline(None);
            assert_eq!(
                io.write_all(b"never-admitted").await.unwrap_err().kind(),
                io::ErrorKind::TimedOut
            );
            drop(io);
            wait_until(|| pool.snapshot().pending_admission == 0).await;
            assert_eq!(
                pool.snapshot().streams_opened,
                1,
                "到期的 RPC 不应准入或发 HEADERS"
            );
            drop((holder, holder_rpc));
            assert_no_rpc_owners(pool.shutdown().await);
            server.close().await;
        }
    })
    .await;
}

#[tokio::test]
async fn queued_rpc_cancel_and_owner_drop_release_only_their_own_opening_and_facts() {
    bounded(async {
        for action in ["handle_cancel", "parent_token_cancel", "owner_drop"] {
            let mut server = Server::new().await;
            let pool = single_stream_pool(&server, None);
            let holder = pool
                .open(Instant::now() + BOUND, &CancellationToken::new())
                .await
                .unwrap();
            let holder_rpc = server.request().await;
            let deadlines = GrpcDeadlineHandle::default();
            let cancellation = CancellationToken::new();
            let observations = facts();
            let weak_facts = Arc::downgrade(&observations);
            let mut io = persistent_io(
                &pool,
                Instant::now() + BOUND,
                cancellation.clone(),
                observations,
                deadlines.clone(),
            );
            if action == "owner_drop" {
                let mut operation = Box::pin(io.write_all(b"not-admitted"));
                poll_fn(|cx| {
                    assert!(operation.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                assert_eq!(pool.snapshot().pending_admission, 1);
                // 丢弃一次操作 future 不等于丢弃持久化 RPC 所有者。
                drop(operation);
                assert_eq!(pool.snapshot().pending_admission, 1);
                drop(io);
            } else {
                let (pending, observed) = oneshot::channel();
                let waiting = tokio::spawn(async move {
                    let result = observed_pending(io.write_all(b"not-admitted"), pending).await;
                    (io, result)
                });
                observed.await.unwrap();
                if action == "handle_cancel" {
                    deadlines.cancel();
                } else {
                    cancellation.cancel();
                }
                let (io, result) = waiting.await.unwrap();
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionAborted);
                // 永久取消必须释放准入等待，不能一直等到调用者再 Drop。
                wait_until(|| pool.snapshot().pending_admission == 0).await;
                drop(io);
            }
            wait_until(|| pool.snapshot().pending_admission == 0 && weak_facts.upgrade().is_none())
                .await;
            assert_eq!(pool.snapshot().active_streams, 1);
            assert_eq!(pool.snapshot().streams_opened, 1);
            // 外部 deadline handle 仍存活，不能据此保留 I/O/facts 所有者。
            deadlines.set_write_deadline(None);
            exchange(holder, holder_rpc, b"unaffected-after-scoped-cancel").await;
            let next = pool
                .open(Instant::now() + BOUND, &CancellationToken::new())
                .await
                .unwrap();
            let rpc = server.request().await;
            exchange(next, rpc, b"next-rpc").await;
            assert_eq!(pool.snapshot().h2_connections_created, 1);
            assert_no_rpc_owners(pool.shutdown().await);
            server.close().await;
        }
    })
    .await;
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "Resumption and final-owner Drop use the same real server counters and deterministic connector gate"
)]
async fn lazy_parent_setup_future_drop_and_local_timeout_preserve_attempt_until_owner_drop() {
    bounded(async {
        let mut server = Server::new().await;
        let mut gated = GatedConnector::new(server.address);
        let pool = make_pool(Arc::clone(&gated.connector), GrpcCorePolicy::strict());
        let deadlines = GrpcDeadlineHandle::default();
        let mut io = persistent_io(
            &pool,
            Instant::now() + BOUND,
            CancellationToken::new(),
            facts(),
            deadlines.clone(),
        );
        let mut read_operation = Box::pin(io.read_u8());
        poll_fn(|cx| {
            assert!(read_operation.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(read_operation);
        let first = gated.events.recv().await.unwrap();
        assert_eq!(first.ordinal, 1);
        let mut write_operation = Box::pin(io.write_all(b"accepted-after-gate"));
        poll_fn(|cx| {
            assert!(write_operation.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(write_operation);
        assert_eq!(gated.starts.load(Ordering::Acquire), 1);
        assert!(!first.cancellation.is_cancelled());
        assert_eq!(
            pool.0
                .state
                .lock()
                .unwrap()
                .connecting
                .as_ref()
                .unwrap()
                .waiters
                .load(Ordering::Acquire),
            1
        );

        deadlines.set_read_deadline(Some(expired_local_deadline()));
        assert!(matches!(
            typed_error(&io.read_u8().await.unwrap_err()),
            GrpcIoError::LocalReadDeadline
        ));
        deadlines.set_read_deadline(None);
        deadlines.set_write_deadline(Some(expired_local_deadline()));
        assert!(matches!(
            typed_error(&io.write_all(b"accepted-after-gate").await.unwrap_err()),
            GrpcIoError::LocalWriteDeadline
        ));
        deadlines.set_write_deadline(None);
        assert_eq!(gated.starts.load(Ordering::Acquire), 1);
        assert_eq!(gated.exits.load(Ordering::Acquire), 0);
        assert!(!first.cancellation.is_cancelled());
        let (pending, observed) = oneshot::channel();
        let resumed = tokio::spawn(async move {
            let result = observed_pending(io.write_all(b"accepted-after-gate"), pending).await;
            (io, result)
        });
        observed.await.unwrap();
        first.release.send(()).unwrap();
        let rpc = server.request().await;
        let (io, result) = resumed.await.unwrap();
        result.unwrap();
        finish_io(io, rpc, b"accepted-after-gate", b"").await;
        assert_eq!(server.counters.accepted.load(Ordering::Acquire), 1);
        assert_eq!(pool.snapshot().streams_opened, 1);
        assert_no_rpc_owners(pool.shutdown().await);

        // 新父建立仍被确定性门禁阻塞。最后 RPC 所有者 Drop 必须释放唯一
        // waiter 和连接器 future；外部句柄不能保留 facts 或连接建立任务。
        let mut final_gate = GatedConnector::new(server.address);
        let final_pool = make_pool(Arc::clone(&final_gate.connector), GrpcCorePolicy::strict());
        let external_handle = GrpcDeadlineHandle::default();
        let observations = facts();
        let weak_facts = Arc::downgrade(&observations);
        let mut final_io = persistent_io(
            &final_pool,
            Instant::now() + BOUND,
            CancellationToken::new(),
            observations,
            external_handle.clone(),
        );
        let mut operation = Box::pin(final_io.write_all(b"never-connected"));
        poll_fn(|cx| {
            assert!(operation.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(operation);
        let final_attempt = final_gate.events.recv().await.unwrap();
        assert!(!final_attempt.cancellation.is_cancelled());
        drop(final_io);
        wait_until(|| {
            final_gate.exits.load(Ordering::Acquire) == 1
                && final_pool.snapshot().parent_tasks_finished == 1
                && weak_facts.upgrade().is_none()
        })
        .await;
        assert!(final_attempt.cancellation.is_cancelled());
        assert_eq!(final_pool.snapshot().h2_connections_created, 0);
        assert_eq!(server.counters.accepted.load(Ordering::Acquire), 1);
        external_handle.set_read_deadline(None);
        external_handle.set_write_deadline(None);
        assert_no_rpc_owners(final_pool.shutdown().await);
        server.close().await;
    })
    .await;
}

#[derive(Default)]
struct DirectionWake {
    count: AtomicUsize,
    changed: tokio::sync::Notify,
}

impl DirectionWake {
    fn bump(&self) {
        self.count.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_waiters();
    }

    async fn after(&self, baseline: usize) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.count.load(Ordering::Acquire) > baseline {
                return;
            }
            changed.await;
        }
    }
}

impl std::task::Wake for DirectionWake {
    fn wake(self: Arc<Self>) {
        self.bump();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.bump();
    }
}

fn bound_non_listening_endpoint() -> (Option<socket2::Socket>, SocketAddr) {
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        // On BSD/XNU, connecting to a bound-but-not-listening TCP socket silently
        // drops SYNs instead of sending immediate RST; bind and drop a listener so
        // the OS immediately replies ECONNREFUSED.
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        (None, address)
    }
    #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
    {
        let socket = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        socket
            .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        let address = socket.local_addr().unwrap().as_socket().unwrap();
        // 保持此原始 socket 存活但不 listen，端口不会被其他对象复用；
        // 放行连接器后执行真正的 OS connect，并取得真实 ConnectionRefused。
        (Some(socket), address)
    }
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "Compare distinct read/write wakers for real TCP success and refusal within one owned task/socket scenario"
)]
async fn one_parent_opening_wakes_distinct_read_write_callers_on_ready_and_failure() {
    use std::task::{Context, Waker};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    bounded(async {
        for succeed in [true, false] {
            let (mut server, refused_endpoint, address) = if succeed {
                let server = Server::new().await;
                let address = server.address;
                (Some(server), None, address)
            } else {
                let (socket, address) = bound_non_listening_endpoint();
                (None, socket, address)
            };
            let mut gated = GatedConnector::new(address);
            let pool = make_pool(Arc::clone(&gated.connector), GrpcCorePolicy {
                max_connections: 1, max_streams_per_connection: 2, ..GrpcCorePolicy::strict()
            });
            let deadlines = GrpcDeadlineHandle::default();
            let mut io = persistent_io(&pool, Instant::now() + BOUND,
                CancellationToken::new(), facts(), deadlines);
            let read_wake = Arc::new(DirectionWake::default());
            let write_wake = Arc::new(DirectionWake::default());
            let read_waker = Waker::from(Arc::clone(&read_wake));
            let write_waker = Waker::from(Arc::clone(&write_wake));
            assert!(!read_waker.will_wake(&write_waker), "必须是两个独立调用者的真实 waker");
            let mut one = [0; 1];
            let mut output = ReadBuf::new(&mut one);
            assert!(Pin::new(&mut io).poll_read(&mut Context::from_waker(&read_waker), &mut output).is_pending());
            assert!(Pin::new(&mut io).poll_write(&mut Context::from_waker(&write_waker), b"q").is_pending());
            let attempt = gated.events.recv().await.unwrap();
            assert_eq!(attempt.ordinal, 1);
            assert!(!attempt.cancellation.is_cancelled());
            assert_eq!(gated.starts.load(Ordering::Acquire), 1);
            assert_eq!(gated.exits.load(Ordering::Acquire), 0);
            assert_eq!(pool.0.state.lock().unwrap().connecting.as_ref().unwrap().waiters.load(Ordering::Acquire), 1,
                "读写调用者必须共同持有唯一真实父建立 waiter");
            let snapshot = pool.snapshot();
            assert_eq!(snapshot.parent_tasks_started, 1);
            assert_eq!(snapshot.parent_tasks_finished, 0);
            assert_eq!(snapshot.physical_connections, 0);
            assert_eq!(snapshot.h2_connections_created, 0);
            assert_eq!(snapshot.streams_opened, 0);
            assert_eq!(snapshot.pending_stream_reservations, 0);
            assert_eq!(snapshot.pending_admission, 0);
            let read_before = read_wake.count.load(Ordering::Acquire);
            let write_before = write_wake.count.load(Ordering::Acquire);
            // 这里不调用任何 deadline setter，也不用测试 task 的 waker
            // 重新 poll 此 I/O。唯一信号来自父建立 future 的 common waker。
            // 成功连接真实 TCP/H2；失败对独占未监听端口执行真实 OS connect。
            attempt.release.send(()).unwrap();
            tokio::join!(read_wake.after(read_before), write_wake.after(write_before));
            assert!(read_wake.count.load(Ordering::Acquire) > read_before);
            assert!(write_wake.count.load(Ordering::Acquire) > write_before);
            if succeed {
                let mut one = [0; 1];
                let mut output = ReadBuf::new(&mut one);
                // Read 调用者驱动同一 opening 转 Ready 后等待响应，Write
                // 调用者仍可接受业务；不要求二者碰巧共享一个 task waker。
                assert!(Pin::new(&mut io).poll_read(&mut Context::from_waker(&read_waker), &mut output).is_pending());
                let accepted = Pin::new(&mut io).poll_write(&mut Context::from_waker(&write_waker), b"q");
                assert!(matches!(accepted, std::task::Poll::Ready(Ok(1))));
                let mut responding = server.as_mut().unwrap().request().await.stream();
                let response = tokio::spawn(async move {
                    responding.write_all(b"R").await.unwrap();
                    responding.shutdown().await.unwrap();
                    let mut upload = Vec::new();
                    responding.read_to_end(&mut upload).await.unwrap();
                    assert_eq!(upload, b"q");
                });
                io.shutdown().await.unwrap();
                loop {
                    let baseline = read_wake.count.load(Ordering::Acquire);
                    let mut one = [0; 1];
                    let mut output = ReadBuf::new(&mut one);
                    match Pin::new(&mut io).poll_read(&mut Context::from_waker(&read_waker), &mut output) {
                        std::task::Poll::Ready(Ok(())) => { assert_eq!(output.filled(), b"R"); break; },
                        std::task::Poll::Ready(Err(error)) => panic!("opening Ready 后读侧失败：{error}"),
                        std::task::Poll::Pending => read_wake.after(baseline).await,
                    }
                }
                let mut suffix = Vec::new();
                io.read_to_end(&mut suffix).await.unwrap();
                assert_eq!(suffix, [] as [u8; 0]);
                response.await.unwrap();
                assert_eq!(pool.snapshot().streams_opened, 1);
                assert_eq!(pool.snapshot().h2_connections_created, 1);
                assert_eq!(server.as_ref().unwrap().counters.accepted.load(Ordering::Acquire), 1);
            } else {
                let mut one = [0; 1];
                let mut output = ReadBuf::new(&mut one);
                let std::task::Poll::Ready(Err(read_error)) = Pin::new(&mut io)
                    .poll_read(&mut Context::from_waker(&read_waker), &mut output)
                else {
                    panic!("共同 opening 已失败却未向已唤醒读调用者交付错误");
                };
                let std::task::Poll::Ready(Err(write_error)) = Pin::new(&mut io)
                    .poll_write(&mut Context::from_waker(&write_waker), b"q")
                else {
                    panic!("共同 opening 已失败却未向已唤醒写调用者交付错误");
                };
                assert_eq!(read_error.kind(), write_error.kind());
                assert_eq!(read_error.to_string(), write_error.to_string());
                assert_eq!(read_error.kind(), io::ErrorKind::ConnectionRefused);
                assert_eq!(pool.snapshot().streams_opened, 0);
                assert_eq!(pool.snapshot().h2_connections_created, 0);
            }
            eprintln!("GRPC_LAZY_DUAL_WAKER opening_success={succeed} distinct_callers=true read_wakes={} write_wakes={} actual_parent_setup_pending=true unique_waiter=1 common_opening_signal=true tcp_failure_connection_refused={}",
                read_wake.count.load(Ordering::Acquire), write_wake.count.load(Ordering::Acquire), !succeed);
            drop(io);
            assert_no_rpc_owners(pool.shutdown().await);
            if let Some(server) = server { server.close().await; }
            drop(refused_endpoint);
        }
    }).await;
}
