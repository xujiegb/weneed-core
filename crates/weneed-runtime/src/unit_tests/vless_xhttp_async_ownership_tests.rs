// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of `vless_xhttp_async_recovery_tests.rs`. These tests retain public
//! futures after a real Pending poll.
//! Native work stays on `driver.block_on`; no helper thread polls the held work.
//! Each observer drops held futures and completes cleanup before assertions.

use std::pin::Pin;

use super::*;

const INDEPENDENT_SHUTDOWN: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug)]
enum HoldKind {
    Read,
    Write,
    CloseWrite,
    EndpointShutdown,
}

#[derive(Debug)]
struct PollObservation {
    pending: bool,
    immediate: Option<String>,
}

async fn observe_one_poll<F>(mut future: Pin<&mut F>) -> PollObservation
where
    F: Future + ?Sized,
    F::Output: std::fmt::Debug,
{
    poll_fn(|context| {
        Poll::Ready(match future.as_mut().poll(context) {
            Poll::Pending => PollObservation {
                pending: true,
                immediate: None,
            },
            Poll::Ready(value) => PollObservation {
                pending: false,
                immediate: Some(format!("{value:?}")),
            },
        })
    })
    .await
}

#[derive(Debug)]
struct ShutdownObservation {
    returned: bool,
    elapsed_us: u128,
    report: Option<VlessXhttpH1AsyncEndpointReport>,
}

async fn observe_shutdown(
    driver: &VlessXhttpH1AsyncDriver,
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
) -> ShutdownObservation {
    let started = Instant::now();
    let mut report = None;
    let result = tokio::time::timeout(INDEPENDENT_SHUTDOWN, async {
        report = Some(endpoint.shutdown().await);
        // Charge a completion notification's task-guard tail to this same
        // budget; do not require a racy instantaneous counter snapshot or move
        // cleanup after Drop of the retained caller future.
        loop {
            let snapshot = driver.snapshot();
            if snapshot.tasks == 0 && snapshot.sessions == 0 && snapshot.timer_subscriptions == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    ShutdownObservation {
        returned: result.is_ok(),
        elapsed_us: started.elapsed().as_micros(),
        report,
    }
}

#[derive(Debug)]
struct HeldOutcome {
    kind: HoldKind,
    primary: PollObservation,
    cleanup_waiter: Option<PollObservation>,
    shutdown: ShutdownObservation,
    driver_before_drop: VlessXhttpH1AsyncDriverSnapshot,
    counters_before_drop: VlessXhttpH1AsyncCounters,
    untouched_read_buffer: Option<bool>,
    progress_after_drop: VlessPayloadProgress,
    packets_after_drop: VlessXhttpH1AsyncPacketCounters,
    replay_rejected: Option<bool>,
    close_waiter_held_us: Option<u128>,
}

impl HeldOutcome {
    fn independent(&self) -> bool {
        self.primary.pending
            && self.primary.immediate.is_none()
            && self
                .cleanup_waiter
                .as_ref()
                .is_none_or(|waiter| waiter.pending && waiter.immediate.is_none())
            && matches!(self.kind, HoldKind::CloseWrite | HoldKind::EndpointShutdown)
                == self.cleanup_waiter.is_some()
            && matches!(self.kind, HoldKind::CloseWrite) == self.close_waiter_held_us.is_some()
            && self.shutdown.returned
            && self.shutdown.elapsed_us <= INDEPENDENT_SHUTDOWN.as_micros()
            && self.shutdown.report.is_some_and(|report| {
                report.connections_remaining == 0
                    && report.requests_remaining == 0
                    && report.sessions_remaining == 0
                    && report.close_errors == 0
            })
            && self.driver_before_drop.tasks == 0
            && self.driver_before_drop.sessions == 0
            && self.driver_before_drop.timer_subscriptions == 0
            && self.counters_before_drop.packet_active == 0
    }
}

async fn idle_target(
    listener: tokio::net::TcpListener,
    observed: Arc<TargetObservation>,
    accepted: oneshot::Sender<()>,
    finish: oneshot::Receiver<()>,
) -> io::Result<()> {
    let (socket, _) = listener.accept().await?;
    observed.connections.fetch_add(1, Ordering::SeqCst);
    accepted
        .send(())
        .map_err(|()| failure("idle target acceptance owner disappeared"))?;
    finish.await.map_err(failure)?;
    // Endpoint cancellation also withdraws Close authority. Closing this
    // fixture after the observation is not claimed as a remote Close proof.
    drop(socket);
    require(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err(),
        "held read redialled the target",
    )
}

fn assert_final_owners(
    endpoint: VlessXhttpH1AsyncEndpointReport,
    driver: VlessXhttpH1AsyncDriverReport,
    server: ServerOutcome,
) -> io::Result<()> {
    require(
        endpoint.connections_remaining == 0
            && endpoint.requests_remaining == 0
            && endpoint.sessions_remaining == 0
            && endpoint.close_errors == 0
            && endpoint.parent_pools_observed == endpoint.parent_pools_closed
            && endpoint.pool_shutdown_overruns == 0,
        "held-future endpoint cleanup retained owners/errors",
    )?;
    let snapshot = driver.snapshot;
    require(
        snapshot.worker_threads == 0
            && snapshot.tasks == 0
            && snapshot.sessions == 0
            && snapshot.timer_subscriptions == 0
            && !snapshot.timer_helper_alive
            && snapshot.cleanup_panics == 0
            && snapshot.cleanup_failures == 0
            && snapshot.tasks_started == snapshot.tasks_finished
            && !driver.external_shutdown_helper,
        "held-future driver cleanup did not join every owner on its declared runtime",
    )?;
    let termination = server.application.map_err(failure)?;
    require(
        matches!(
            termination,
            XhttpVlessApplicationTermination::EndOfStream
                | XhttpVlessApplicationTermination::Cancelled
        ),
        "unexpected default-server termination after explicit cancellation",
    )?;
    let server = server.shutdown.map_err(failure)?;
    let transport = server.transport();
    let snapshot = transport.snapshot();
    require(
        server.live_sessions() == 0
            && snapshot.live_connections() == 0
            && snapshot.live_requests() == 0
            && snapshot.live_workers() == 0
            && !transport.drain_timed_out(),
        "held-future default server did not drain",
    )
}

#[allow(clippy::too_many_arguments, reason = "test helper threads explicit read-hold barriers, driver handles, and cancellation tokens")]
async fn held_read_work(
    driver: &VlessXhttpH1AsyncDriver,
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    request: &CancellationToken,
    accepted: oneshot::Receiver<()>,
    finish: oneshot::Sender<()>,
    kind: HoldKind,
) -> io::Result<HeldOutcome> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let (mut reader, mut writer) = endpoint
        .establish(&destination, Instant::now() + BUDGET, request)
        .await
        .map_err(failure)?
        .into_parts();
    accepted.await.map_err(failure)?;
    let mut output = [0xA5; 31];
    let mut held = Box::pin(reader.read(&mut output));
    let primary = observe_one_poll(held.as_mut()).await;
    let (cleanup_waiter, shutdown, close_waiter_held_us, driver_before_drop, counters_before_drop) =
        if matches!(kind, HoldKind::CloseWrite) {
            let started = Instant::now();
            let mut closing = Box::pin(writer.close_write());
            let observed = observe_one_poll(closing.as_mut()).await;
            let shutdown = observe_shutdown(driver, endpoint).await;
            let driver_before_drop = driver.snapshot();
            let counters_before_drop = endpoint.counters();
            drop(closing);
            (
                Some(observed),
                shutdown,
                Some(started.elapsed().as_micros()),
                driver_before_drop,
                counters_before_drop,
            )
        } else {
            let shutdown = observe_shutdown(driver, endpoint).await;
            (None, shutdown, None, driver.snapshot(), endpoint.counters())
        };
    // All snapshots precede Drop of either retained public future.
    drop(held);
    let untouched_read_buffer = Some(output == [0xA5; 31]);
    let _cleanup = endpoint.shutdown().await;
    let progress_after_drop = writer.progress();
    let packets_after_drop = writer.packet_counters();
    drop((reader, writer));
    finish
        .send(())
        .map_err(|()| failure("idle target finish owner disappeared"))?;
    Ok(HeldOutcome {
        kind,
        primary,
        cleanup_waiter,
        shutdown,
        driver_before_drop,
        counters_before_drop,
        untouched_read_buffer,
        progress_after_drop,
        packets_after_drop,
        replay_rejected: None,
        close_waiter_held_us,
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end held-read ownership scenario verifies listener, driver, hold release, and cleanup sequentially")]
fn run_held_read(kind: HoldKind, repeat: usize) -> io::Result<HeldOutcome> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let target_address = listener.local_addr()?;
    let server = DefaultServer::new(target_address)?;
    let server_address = server.address;
    let dials = Arc::clone(&server.dials);
    let observed = Arc::new(TargetObservation::default());
    let mut driver = VlessXhttpH1AsyncDriver::new(4)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &outbound(server_address),
        platform,
        client_policy(),
    )
    .map_err(failure)?
    .spawn_async(&driver, server_address)
    .map_err(failure)?;
    let request = CancellationToken::new();
    let (client, target, endpoint_report) = driver.block_on(async {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let (accepted_tx, accepted) = oneshot::channel();
        let (finish, finishing) = oneshot::channel();
        let (client, target) = tokio::join!(
            bounded(held_read_work(
                &driver,
                &endpoint,
                target_address,
                &request,
                accepted,
                finish,
                kind
            )),
            bounded(idle_target(
                listener,
                Arc::clone(&observed),
                accepted_tx,
                finishing
            )),
        );
        if client.is_err() || target.is_err() {
            request.cancel();
        }
        let endpoint_report = endpoint.shutdown().await;
        Ok::<_, io::Error>((client, target, endpoint_report))
    })?;
    let counters = endpoint.counters();
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    eprintln!(
        "H1_NATIVE_HELD kind={kind:?} repeat={repeat} observation={client:?} target={target:?} target_connections={} dials={} counters={counters:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?} close_http_budget_us=500000 close_reply_held=false",
        observed.connections.load(Ordering::SeqCst),
        dials.load(Ordering::SeqCst)
    );
    let outcome = client?;
    target?;
    assert_final_owners(endpoint_report, driver_report?, server_report?)?;
    require(
        outcome.untouched_read_buffer == Some(true),
        "held Pending read modified the caller's buffer",
    )?;
    require(
        observed.connections.load(Ordering::SeqCst) == 1 && dials.load(Ordering::SeqCst) == 1,
        "held read did not use one real target",
    )?;
    require(
        counters.packet_attempts == 1
            && counters.packet_exact_acked == 1
            && counters.packet_retries == 0
            && counters.packet_failures == 0,
        "held idle read changed initial Packet facts",
    )?;
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(outcome)
}

#[allow(clippy::too_many_arguments, reason = "test helper threads explicit write-hold barriers, driver handles, and cancellation tokens")]
async fn held_write_work(
    driver: &VlessXhttpH1AsyncDriver,
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    upload: &[u8],
    request: &CancellationToken,
    fault: FaultControl,
    received: oneshot::Receiver<()>,
    finish: oneshot::Sender<bool>,
    kind: HoldKind,
) -> io::Result<HeldOutcome> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let (reader, mut writer) = endpoint
        .establish(&destination, Instant::now() + BUDGET, request)
        .await
        .map_err(failure)?
        .into_parts();
    let mut held = Box::pin(writer.write(upload));
    tokio::select! {
        result = &mut held => return Err(failure(format!("write bypassed the real exact-ACK hold: {result:?}"))),
        ready = fault.ready => ready.map_err(failure)?,
    }
    received.await.map_err(failure)?;
    // The proxy holds the unchanged exact ACK, and the real target has already
    // received this payload. The public write is now deliberately not polled.
    let primary = observe_one_poll(held.as_mut()).await;
    let (cleanup_waiter, shutdown, driver_before_drop, counters_before_drop) =
        if matches!(kind, HoldKind::EndpointShutdown) {
            let mut closing = Box::pin(endpoint.shutdown());
            let observed = observe_one_poll(closing.as_mut()).await;
            let shutdown = observe_shutdown(driver, endpoint).await;
            let driver_before_drop = driver.snapshot();
            let counters_before_drop = endpoint.counters();
            drop(closing);
            (
                Some(observed),
                shutdown,
                driver_before_drop,
                counters_before_drop,
            )
        } else {
            let shutdown = observe_shutdown(driver, endpoint).await;
            (None, shutdown, driver.snapshot(), endpoint.counters())
        };
    drop(held);
    let progress_after_drop = writer.progress();
    let packets_after_drop = writer.packet_counters();
    let before_replay = packets_after_drop.attempts;
    let replay_rejected = writer
        .write(b"must-not-submit-after-shutdown")
        .await
        .is_err()
        && writer.packet_counters().attempts == before_replay;
    let _cleanup = endpoint.shutdown().await;
    fault
        .release
        .send(())
        .map_err(|()| failure("held exact-ACK release owner disappeared"))?;
    // The target's existing bounded finish path yields and preserves the
    // actual proxy late_ack_releases fact; the final check requires that fact.
    finish
        .send(false)
        .map_err(|_| failure("received target finish owner disappeared"))?;
    drop((reader, writer));
    Ok(HeldOutcome {
        kind,
        primary,
        cleanup_waiter,
        shutdown,
        driver_before_drop,
        counters_before_drop,
        untouched_read_buffer: None,
        progress_after_drop,
        packets_after_drop,
        replay_rejected: Some(replay_rejected),
        close_waiter_held_us: None,
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end held-write ownership scenario verifies target, driver, hold release, and cleanup sequentially")]
fn run_held_write(kind: HoldKind, repeat: usize) -> io::Result<HeldOutcome> {
    let target_listener = TcpListener::bind("127.0.0.1:0")?;
    target_listener.set_nonblocking(true)?;
    let target_address = target_listener.local_addr()?;
    let proxy_listener = TcpListener::bind("127.0.0.1:0")?;
    proxy_listener.set_nonblocking(true)?;
    let proxy_address = proxy_listener.local_addr()?;
    let server = DefaultServer::new(target_address)?;
    let server_address = server.address;
    let dials = Arc::clone(&server.dials);
    let observed = Arc::new(TargetObservation::default());
    let mut driver = VlessXhttpH1AsyncDriver::new(4)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &outbound(proxy_address),
        platform,
        client_policy(),
    )
    .map_err(failure)?
    .spawn_async(&driver, proxy_address)
    .map_err(failure)?;
    let upload = payload(RECOVERY_PAYLOAD_BYTES, 29 + repeat);
    let request = CancellationToken::new();
    let (client, target, endpoint_report, proxy) = driver.block_on(async {
        let target_listener = tokio::net::TcpListener::from_std(target_listener)?;
        let proxy_listener = tokio::net::TcpListener::from_std(proxy_listener)?;
        let (proxy, fault) =
            FaultProxy::start(proxy_listener, server_address, FaultCase::DropWrite);
        let (received_tx, received) = oneshot::channel();
        let (finish, finishing) = oneshot::channel();
        let (client, target) = tokio::join!(
            bounded(held_write_work(
                &driver,
                &endpoint,
                target_address,
                &upload,
                &request,
                fault,
                received,
                finish,
                kind
            )),
            bounded(recovery_target(
                target_listener,
                &upload,
                &[],
                Arc::clone(&observed),
                received_tx,
                finishing,
                false
            )),
        );
        if client.is_err() || target.is_err() {
            request.cancel();
        }
        let endpoint_report = endpoint.shutdown().await;
        let proxy = proxy.finish().await;
        Ok::<_, io::Error>((client, target, endpoint_report, proxy))
    })?;
    let counters = endpoint.counters();
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    let posts = proxy.as_ref().map(|proxy| {
        proxy
            .posts
            .iter()
            .map(|post| {
                (
                    post.connection,
                    post.session.clone(),
                    post.sequence,
                    observation(&post.payload),
                    post.upstream_status,
                    post.upstream_acks.clone(),
                )
            })
            .collect::<Vec<_>>()
    });
    eprintln!(
        "H1_NATIVE_HELD kind={kind:?} repeat={repeat} observation={client:?} target={:?} target_connections={} dials={} posts={posts:?} proxy={:?} counters={counters:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?} close_http_budget_us=500000 close_reply_held=false",
        target.as_ref().map(|bytes| observation(bytes)),
        observed.connections.load(Ordering::SeqCst),
        dials.load(Ordering::SeqCst),
        proxy.as_ref().map(|proxy| (
            proxy.accepted,
            proxy.completed,
            proxy.faults,
            proxy.late_ack_releases,
            &proxy.expected_disconnects,
            &proxy.errors
        ))
    );
    let outcome = client?;
    let target = target?;
    let proxy = proxy?;
    assert_final_owners(endpoint_report, driver_report?, server_report?)?;
    require(
        target == upload && observed.received.load(Ordering::SeqCst) == upload.len(),
        "real target receipt changed",
    )?;
    require(
        observed.connections.load(Ordering::SeqCst) == 1 && dials.load(Ordering::SeqCst) == 1,
        "held write redialled its target",
    )?;
    require(
        proxy.accepted == proxy.completed
            && proxy.errors.is_empty()
            && proxy.faults == 1
            && proxy.late_ack_releases == 1,
        "proxy did not join or release its real held ACK exactly once",
    )?;
    let initial = proxy
        .posts
        .iter()
        .filter(|post| post.sequence == 0)
        .collect::<Vec<_>>();
    let business = proxy
        .posts
        .iter()
        .filter(|post| post.sequence == 1)
        .collect::<Vec<_>>();
    require(
        initial.len() == 1 && business.len() == 1 && proxy.posts.len() == 2,
        "held write or late ACK submitted another POST",
    )?;
    require(
        business[0].session == initial[0].session
            && business[0].payload == upload
            && business[0].upstream_status == Some(200)
            && business[0].upstream_acks == [b"1".to_vec()],
        "held response was not the original exact ACK for the delivered payload",
    )?;
    require(
        outcome.progress_after_drop.submitted() == 0
            && outcome.progress_after_drop.acknowledged() == 0
            && outcome.progress_after_drop.uncertain() == upload.len(),
        "submitted unconfirmed write lost its exact Uncertain range",
    )?;
    require(
        outcome.replay_rejected == Some(true)
            && counters.packet_attempts == 2
            && counters.packet_retries == 0
            && counters.packet_exact_acked == 1
            && counters.packet_failures == 1
            && counters.packet_active == 0,
        "held write/late ACK changed Packet terminal accounting",
    )?;
    require(
        outcome.packets_after_drop.attempts == 2
            && outcome.packets_after_drop.exact_acked == 1
            && outcome.packets_after_drop.failed_operations == 1
            && outcome.packets_after_drop.active_operations == 0,
        "dropping completed held write double-counted or retained its operation",
    )?;
    drop(TcpListener::bind(proxy_address)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(outcome)
}

fn assert_three_independent(outcomes: &[io::Result<HeldOutcome>]) {
    assert_eq!(outcomes.len(), REPEATS);
    assert!(
        outcomes
            .iter()
            .all(|outcome| outcome.as_ref().is_ok_and(HeldOutcome::independent)),
        "retained caller futures prevented independent shutdown (all repeats already cleaned up): {outcomes:?}"
    );
}

#[test]
fn native_owned_shutdown_ignores_a_retained_pending_read_future() {
    let outcomes = (0..REPEATS)
        .map(|repeat| run_held_read(HoldKind::Read, repeat))
        .collect::<Vec<_>>();
    assert_three_independent(&outcomes);
}

#[test]
fn native_owned_shutdown_finishes_a_retained_committed_write_without_replay() {
    let outcomes = (0..REPEATS)
        .map(|repeat| run_held_write(HoldKind::Write, repeat))
        .collect::<Vec<_>>();
    assert_three_independent(&outcomes);
}

#[test]
fn native_owned_shutdown_does_not_depend_on_a_retained_close_write_waiter() {
    let outcomes = (0..REPEATS)
        .map(|repeat| run_held_read(HoldKind::CloseWrite, repeat))
        .collect::<Vec<_>>();
    assert_three_independent(&outcomes);
}

#[test]
fn native_owned_shutdown_does_not_depend_on_an_earlier_shutdown_waiter() {
    let outcomes = (0..REPEATS)
        .map(|repeat| run_held_write(HoldKind::EndpointShutdown, repeat))
        .collect::<Vec<_>>();
    assert_three_independent(&outcomes);
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools, reason = "test snapshot struct records orthogonal boolean retirement invariants")] // Independent observed owner states, not configuration switches.
struct AutomaticRetirementSnapshot {
    closed: bool,
    read_absent: bool,
    read_busy: bool,
    permit_released: bool,
    live_connections: usize,
    live_requests: usize,
    queued_waiters: usize,
    observed_pools: usize,
    accounted_pools: usize,
    driver: VlessXhttpH1AsyncDriverSnapshot,
    counters: VlessXhttpH1AsyncCounters,
}

impl AutomaticRetirementSnapshot {
    fn complete(&self) -> bool {
        self.closed
            && self.read_absent
            && !self.read_busy
            && self.permit_released
            && self.live_connections == 0
            && self.live_requests == 0
            && self.queued_waiters == 0
            && self.observed_pools > 0
            && self.accounted_pools == self.observed_pools
            && self.driver.sessions == 0
            && self.driver.tasks == 0
            && self.driver.timer_subscriptions == 0
            && self.driver.cleanup_panics == 0
            && self.driver.cleanup_failures == 0
            && self.counters.ack_stopped == 1
            && self.counters.packet_active == 0
    }
}

fn automatic_snapshot(
    reader: &VlessXhttpH1AsyncReadHalf,
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    driver: &VlessXhttpH1AsyncDriver,
) -> AutomaticRetirementSnapshot {
    let (read_absent, read_busy) = {
        let slot = reader.session.read.lock().unwrap();
        (slot.state.is_none(), slot.busy)
    };
    let permit_released = reader.session.tasks.permit.lock().unwrap().is_none();
    let (observed_pools, retired_closed, pools) = {
        let registry = endpoint.inner.pools.lock().unwrap();
        (registry.created, registry.retired_closed, registry.active())
    };
    let mut snapshot = AutomaticRetirementSnapshot {
        closed: reader.session.closed.load(Ordering::Acquire),
        read_absent,
        read_busy,
        permit_released,
        live_connections: 0,
        live_requests: 0,
        queued_waiters: 0,
        observed_pools,
        accounted_pools: retired_closed + pools.len(),
        driver: driver.snapshot(),
        counters: endpoint.counters(),
    };
    for pool in pools {
        let pool = pool.snapshot();
        snapshot.live_connections += pool.live_connections();
        snapshot.live_requests += pool.live_requests();
        snapshot.queued_waiters += pool.queued_waiters();
    }
    snapshot
}

#[derive(Debug)]
struct AutomaticDropOutcome {
    pending: PollObservation,
    automatic: bool,
    elapsed_us: u128,
    before_any_close: AutomaticRetirementSnapshot,
    progress: VlessPayloadProgress,
    replay_rejected: bool,
}

#[allow(clippy::too_many_arguments, reason = "test helper passes explicit automatic-drop synchronization primitives and driver handles")]
async fn automatic_drop_work(
    driver: &VlessXhttpH1AsyncDriver,
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    target: SocketAddr,
    upload: &[u8],
    request: &CancellationToken,
    fault: FaultControl,
    received: oneshot::Receiver<()>,
    finish: oneshot::Sender<bool>,
) -> io::Result<AutomaticDropOutcome> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(target.ip()), target.port());
    let (reader, mut writer) = endpoint
        .establish(&destination, Instant::now() + BUDGET, request)
        .await
        .map_err(failure)?
        .into_parts();
    let mut writing = Box::pin(writer.write(upload));
    tokio::select! {
        result = &mut writing => return Err(failure(format!("automatic-retirement write bypassed exact-ACK hold: {result:?}"))),
        ready = fault.ready => ready.map_err(failure)?,
    }
    received.await.map_err(failure)?;
    let pending = observe_one_poll(writing.as_mut()).await;
    let started = Instant::now();
    drop(writing);
    // Keep BOTH public halves and the endpoint alive. In this interval there
    // is no explicit abort, close, shutdown or second write to trigger cleanup.
    let automatic = tokio::time::timeout(INDEPENDENT_SHUTDOWN, async {
        loop {
            if automatic_snapshot(&reader, endpoint, driver).complete() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .is_ok();
    let elapsed_us = started.elapsed().as_micros();
    let before_any_close = automatic_snapshot(&reader, endpoint, driver);
    let progress = writer.progress();
    let attempts = writer.packet_counters().attempts;
    let replay_rejected = writer
        .write(b"must-not-submit-after-write-abandonment")
        .await
        .is_err()
        && writer.packet_counters().attempts == attempts;
    fault
        .release
        .send(())
        .map_err(|()| failure("automatic-retirement ACK gate disappeared"))?;
    finish
        .send(false)
        .map_err(|_| failure("automatic-retirement target owner disappeared"))?;
    drop((reader, writer));
    Ok(AutomaticDropOutcome {
        pending,
        automatic,
        elapsed_us,
        before_any_close,
        progress,
        replay_rejected,
    })
}

#[allow(clippy::too_many_lines, reason = "end-to-end automatic write-drop ownership scenario runs setup, drop trigger, and resource assertions sequentially")]
fn run_automatic_write_drop(repeat: usize) -> io::Result<AutomaticDropOutcome> {
    let target_listener = TcpListener::bind("127.0.0.1:0")?;
    target_listener.set_nonblocking(true)?;
    let target_address = target_listener.local_addr()?;
    let proxy_listener = TcpListener::bind("127.0.0.1:0")?;
    proxy_listener.set_nonblocking(true)?;
    let proxy_address = proxy_listener.local_addr()?;
    let server = DefaultServer::new(target_address)?;
    let server_address = server.address;
    let dials = Arc::clone(&server.dials);
    let observed = Arc::new(TargetObservation::default());
    let mut driver = VlessXhttpH1AsyncDriver::new(4)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &outbound(proxy_address),
        platform,
        client_policy(),
    )
    .map_err(failure)?
    .spawn_async(&driver, proxy_address)
    .map_err(failure)?;
    let upload = payload(RECOVERY_PAYLOAD_BYTES, 41 + repeat);
    let request = CancellationToken::new();
    let (client, target, endpoint_report, proxy) = driver.block_on(async {
        let target_listener = tokio::net::TcpListener::from_std(target_listener)?;
        let proxy_listener = tokio::net::TcpListener::from_std(proxy_listener)?;
        let (proxy, fault) =
            FaultProxy::start(proxy_listener, server_address, FaultCase::DropWrite);
        let (received_tx, received) = oneshot::channel();
        let (finish, finishing) = oneshot::channel();
        let (client, target) = tokio::join!(
            bounded(automatic_drop_work(
                &driver,
                &endpoint,
                target_address,
                &upload,
                &request,
                fault,
                received,
                finish
            )),
            bounded(recovery_target(
                target_listener,
                &upload,
                &[],
                Arc::clone(&observed),
                received_tx,
                finishing,
                true
            )),
        );
        if client.is_err() || target.is_err() {
            request.cancel();
        }
        let endpoint_report = endpoint.shutdown().await;
        let proxy = proxy.finish().await;
        Ok::<_, io::Error>((client, target, endpoint_report, proxy))
    })?;
    let counters = endpoint.counters();
    drop(endpoint);
    let driver_report = driver.shutdown();
    let server_report = server.finish();
    let posts = proxy.as_ref().map(|proxy| {
        proxy
            .posts
            .iter()
            .map(|post| {
                (
                    post.connection,
                    post.session.clone(),
                    post.sequence,
                    observation(&post.payload),
                    post.upstream_status,
                    post.upstream_acks.clone(),
                )
            })
            .collect::<Vec<_>>()
    });
    eprintln!(
        "H1_NATIVE_AUTOMATIC_WRITE_DROP repeat={repeat} observation={client:?} target={:?} target_connections={} dials={} posts={posts:?} proxy={:?} counters={counters:?} endpoint={endpoint_report:?} driver={driver_report:?} server={server_report:?} close_http_budget_us=500000 close_reply_held=false",
        target.as_ref().map(|bytes| observation(bytes)),
        observed.connections.load(Ordering::SeqCst),
        dials.load(Ordering::SeqCst),
        proxy.as_ref().map(|proxy| (
            proxy.accepted,
            proxy.completed,
            proxy.faults,
            proxy.late_ack_releases,
            &proxy.expected_disconnects,
            &proxy.errors
        ))
    );
    let outcome = client?;
    let target = target?;
    let proxy = proxy?;
    assert_final_owners(endpoint_report, driver_report?, server_report?)?;
    require(
        target == upload
            && observed.connections.load(Ordering::SeqCst) == 1
            && dials.load(Ordering::SeqCst) == 1,
        "automatic write retirement changed target delivery",
    )?;
    require(
        proxy.accepted == proxy.completed
            && proxy.errors.is_empty()
            && proxy.faults == 1
            && proxy.late_ack_releases == 1,
        "automatic write retirement did not clean the exact-ACK proxy",
    )?;
    require(
        proxy.posts.len() == 2
            && proxy.posts[0].sequence == 0
            && proxy.posts[1].sequence == 1
            && proxy.posts[0].session == proxy.posts[1].session
            && proxy.posts[1].payload == upload
            && proxy.posts[1].upstream_status == Some(200)
            && proxy.posts[1].upstream_acks == [b"1".to_vec()],
        "automatic write retirement submitted a later POST or lost original ACK identity",
    )?;
    require(
        outcome.progress.submitted() == 0
            && outcome.progress.acknowledged() == 0
            && outcome.progress.uncertain() == upload.len()
            && outcome.replay_rejected,
        "automatic write retirement changed Uncertain ownership",
    )?;
    require(
        counters.packet_attempts == 2
            && counters.packet_retries == 0
            && counters.packet_exact_acked == 1
            && counters.packet_failures == 1
            && counters.packet_active == 0,
        "automatic write retirement changed Packet counts",
    )?;
    drop(TcpListener::bind(proxy_address)?);
    drop(TcpListener::bind(server_address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(outcome)
}

#[test]
fn native_owned_write_drop_retires_the_failed_session_while_halves_remain_live() {
    let outcomes = (0..REPEATS)
        .map(run_automatic_write_drop)
        .collect::<Vec<_>>();
    assert!(
        outcomes
            .iter()
            .all(|outcome| outcome.as_ref().is_ok_and(|outcome| {
                outcome.pending.pending
                    && outcome.pending.immediate.is_none()
                    && outcome.automatic
                    && outcome.elapsed_us <= INDEPENDENT_SHUTDOWN.as_micros()
                    && outcome.before_any_close.complete()
            })),
        "write abandonment required a later close/Drop to release its session (all repeats cleaned): {outcomes:?}"
    );
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResponseErrorCase {
    SilentDeadline,
    InvalidChunk,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ResponseErrorEntry {
    WaitResponse,
    Read,
}

#[derive(Debug)]
struct ResponseErrorConnection {
    method: String,
    initial_packet_bytes: usize,
    invalid_chunk_sent: bool,
    downlink_peer_eof: bool,
}

#[derive(Debug, Default)]
struct ResponseErrorPeerReport {
    accepted: usize,
    completed: usize,
    connections: Vec<ResponseErrorConnection>,
    errors: Vec<String>,
}

// This deliberately limited raw peer proves error propagation only. It does
// not represent a default application server or a real business target.
async fn response_error_connection(
    stream: tokio::net::TcpStream,
    case: ResponseErrorCase,
    after_begin: CancellationToken,
) -> io::Result<ResponseErrorConnection> {
    let mut peer = BufReader::new(stream);
    let wire = raw_head(&mut peer)
        .await?
        .ok_or_else(|| failure("error peer received no HTTP request"))?;
    let H1HeadDecode::Complete { head, consumed } =
        decode_h1_request_head(&wire, H1CodecLimits::default()).map_err(failure)?
    else {
        return Err(failure("error peer request did not decode"));
    };
    require(
        consumed == wire.len(),
        "error peer request included trailing bytes",
    )?;
    let mut observed = ResponseErrorConnection {
        method: head.method().to_owned(),
        initial_packet_bytes: 0,
        invalid_chunk_sent: false,
        downlink_peer_eof: false,
    };
    match head.method() {
        "GET" => {
            require(
                matches!(
                    head.framing(),
                    H1BodyFraming::None | H1BodyFraming::ContentLength(0)
                ),
                "error peer GET carried a body",
            )?;
            // No reliable capability header: this is the existing LegacyRaw
            // branch, so no ACK worker/reconnect can hide the body error.
            peer.get_mut()
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await?;
            peer.get_mut().flush().await?;
            after_begin.cancelled().await;
            if case == ResponseErrorCase::InvalidChunk {
                peer.get_mut()
                    .write_all(b"not-a-hex-chunk-size\r\n")
                    .await?;
                peer.get_mut().flush().await?;
                observed.invalid_chunk_sent = true;
            }
            let mut extra = [0; 1];
            observed.downlink_peer_eof = match peer.read(&mut extra).await {
                Ok(0) => true,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                    ) =>
                {
                    true
                }
                Ok(_) => {
                    return Err(failure(
                        "error peer received another request on the downlink",
                    ));
                }
                Err(error) => return Err(error),
            };
        }
        "POST" => {
            let path = head.target().split('?').next().unwrap_or_default();
            require(
                path.rsplit('/').next() == Some("0"),
                "error peer received a noninitial Packet",
            )?;
            let H1BodyFraming::ContentLength(length) = head.framing() else {
                return Err(failure("error peer initial Packet was not length framed"));
            };
            require(
                length > 0 && length <= 4096,
                "error peer initial Packet length was invalid",
            )?;
            let mut initial = vec![0; length];
            peer.read_exact(&mut initial).await?;
            observed.initial_packet_bytes = initial.len();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{PACKET_ACK_HEADER_NAME}: 0\r\nConnection: close\r\n\r\n"
            );
            peer.get_mut().write_all(reply.as_bytes()).await?;
            peer.get_mut().flush().await?;
            peer.get_mut().shutdown().await?;
        }
        _ => return Err(failure("error peer received an unexpected HTTP method")),
    }
    Ok(observed)
}

fn record_response_error_connection(
    report: &mut ResponseErrorPeerReport,
    result: Result<io::Result<ResponseErrorConnection>, tokio::task::JoinError>,
) {
    report.completed += 1;
    match result {
        Ok(Ok(connection)) => report.connections.push(connection),
        Ok(Err(error)) => report.errors.push(error.to_string()),
        Err(error) => report.errors.push(error.to_string()),
    }
}

async fn response_error_peer(
    listener: tokio::net::TcpListener,
    case: ResponseErrorCase,
    after_begin: CancellationToken,
    stop: CancellationToken,
) -> ResponseErrorPeerReport {
    let mut report = ResponseErrorPeerReport::default();
    let mut workers = JoinSet::new();
    let running = tokio::time::timeout(BUDGET, async {
        while report.accepted < 2 || !workers.is_empty() {
            tokio::select! {
                biased;
                () = stop.cancelled() => return Err(failure("error peer stopped before its two connections completed")),
                Some(result) = workers.join_next(), if !workers.is_empty() => {
                    record_response_error_connection(&mut report, result);
                    require(report.errors.is_empty(), "error peer connection failed")?;
                }
                accepted = listener.accept() => {
                    let (stream, _) = accepted?;
                    require(report.accepted < 2, "error peer received a third connection")?;
                    report.accepted += 1;
                    let after_begin = after_begin.clone();
                    let stop = stop.clone();
                    workers.spawn(async move {
                        tokio::select! {
                            biased;
                            () = stop.cancelled() => Err(failure("error peer connection cancelled before completion")),
                            result = response_error_connection(stream, case, after_begin) => result,
                        }
                    });
                }
            }
        }
        Ok::<_, io::Error>(())
    }).await;
    match running {
        Ok(Ok(())) => (),
        Ok(Err(error)) => report.errors.push(error.to_string()),
        Err(error) => report.errors.push(error.to_string()),
    }
    stop.cancel();
    // Retain and join every accepted worker on both success and error paths.
    while let Some(result) = workers.join_next().await {
        record_response_error_connection(&mut report, result);
    }
    report
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools, reason = "test outcome struct records independent boolean response-error state flags")] // Independent observations distinguish deadline and cancellation.
struct ResponseErrorOutcome {
    category: Option<VlessXhttpClientSessionError>,
    entered_before_deadline: bool,
    deadline_reached: bool,
    wait_elapsed_us: u128,
    session_cancelled_at_return: bool,
    request_cancelled: bool,
    outward_read_kind: Option<io::ErrorKind>,
    source_read_kind: Option<io::ErrorKind>,
    source_read_message: Option<String>,
    read_buffer_untouched: Option<bool>,
}

async fn response_error_client(
    endpoint: &VlessXhttpH1AsyncClientEndpoint,
    address: SocketAddr,
    case: ResponseErrorCase,
    entry: ResponseErrorEntry,
    request: &CancellationToken,
    after_begin: &CancellationToken,
) -> io::Result<ResponseErrorOutcome> {
    let destination =
        weneed_routing_core::Destination::new(Network::Tcp, Host::Ip(address.ip()), address.port());
    let deadline = Instant::now()
        + if case == ResponseErrorCase::SilentDeadline {
            Duration::from_secs(1)
        } else {
            BUDGET
        };
    let ready = endpoint
        .begin(&destination, deadline, request)
        .await
        .map_err(failure)?;
    let session = Arc::clone(&ready.reader.session);
    let started = Instant::now();
    let mut observed = ResponseErrorOutcome {
        category: None,
        entered_before_deadline: started < deadline,
        deadline_reached: false,
        wait_elapsed_us: 0,
        session_cancelled_at_return: false,
        request_cancelled: false,
        outward_read_kind: None,
        source_read_kind: None,
        source_read_message: None,
        read_buffer_untouched: None,
    };
    // Packet ACK and the complete HTTP head have already made begin succeed.
    // Only now may this separate fixture gate inject invalid HTTP body bytes.
    after_begin.cancel();
    match entry {
        ResponseErrorEntry::WaitResponse => {
            observed.category = match ready.wait_response().await {
                Ok(established) => {
                    drop(established);
                    None
                }
                Err(error) => Some(error),
            };
        }
        ResponseErrorEntry::Read => {
            let (mut reader, writer) = ready.into_parts();
            let mut buffer = [0xA5; 19];
            if let Err(error) = reader.read(&mut buffer).await {
                observed.outward_read_kind = Some(error.kind());
                if let Some(captured) = error
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<CapturedNativeReadError>())
                {
                    observed.category = Some(captured.category());
                    if let Some(source) = std::error::Error::source(captured)
                        .and_then(|source| source.downcast_ref::<io::Error>())
                    {
                        observed.source_read_kind = Some(source.kind());
                        observed.source_read_message = Some(source.to_string());
                    }
                }
            }
            observed.read_buffer_untouched = Some(buffer == [0xA5; 19]);
            drop((reader, writer));
        }
    }
    observed.wait_elapsed_us = started.elapsed().as_micros();
    observed.deadline_reached = Instant::now() >= deadline;
    observed.session_cancelled_at_return = session.cancellation.is_cancelled();
    observed.request_cancelled = request.is_cancelled();
    Ok(observed)
}

#[allow(clippy::too_many_lines, reason = "end-to-end response-error ownership scenario verifies proxy fault injection, error classification, and cleanup sequentially")]
fn run_response_error(
    case: ResponseErrorCase,
    entry: ResponseErrorEntry,
    repeat: usize,
) -> io::Result<ResponseErrorOutcome> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let mut driver = VlessXhttpH1AsyncDriver::new(2)?;
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
        &outbound(address),
        platform,
        client_policy(),
    )
    .map_err(failure)?
    .spawn_async(&driver, address)
    .map_err(failure)?;
    let request = CancellationToken::new();
    let after_begin = CancellationToken::new();
    let stop = CancellationToken::new();
    let (client, endpoint_report, peer) = driver.block_on(async {
        let listener = tokio::net::TcpListener::from_std(listener)?;
        let ((client, endpoint_report), peer) = tokio::join!(
            async {
                let client = bounded(response_error_client(
                    &endpoint,
                    address,
                    case,
                    entry,
                    &request,
                    &after_begin,
                ))
                .await;
                if client.is_err() {
                    stop.cancel();
                }
                let endpoint_report = endpoint.shutdown().await;
                (client, endpoint_report)
            },
            response_error_peer(listener, case, after_begin.clone(), stop.clone()),
        );
        Ok::<_, io::Error>((client, endpoint_report, peer))
    })?;
    let counters = endpoint.counters();
    drop(endpoint);
    let driver_report = driver.shutdown();
    eprintln!(
        "H1_NATIVE_RESPONSE_ERROR case={case:?} entry={entry:?} repeat={repeat} client={client:?} peer={peer:?} counters={counters:?} endpoint={endpoint_report:?} driver={driver_report:?} fixture=raw-http-two-connections-business-not-exercised"
    );
    let observed = client?;
    let driver_report = driver_report?;
    let final_snapshot = driver_report.snapshot;
    require(
        endpoint_report.connections_remaining == 0
            && endpoint_report.requests_remaining == 0
            && endpoint_report.sessions_remaining == 0
            && endpoint_report.close_errors == 0
            && endpoint_report.parent_pools_observed == endpoint_report.parent_pools_closed
            && endpoint_report.pool_shutdown_overruns == 0,
        "response error endpoint retained an owner or cleanup error",
    )?;
    require(
        final_snapshot.worker_threads == 0
            && final_snapshot.tasks == 0
            && final_snapshot.sessions == 0
            && final_snapshot.timer_subscriptions == 0
            && !final_snapshot.timer_helper_alive
            && final_snapshot.cleanup_panics == 0
            && final_snapshot.cleanup_failures == 0
            && final_snapshot.tasks_started == final_snapshot.tasks_finished
            && !driver_report.external_shutdown_helper,
        "response error driver did not join all owners",
    )?;
    require(
        peer.accepted == 2
            && peer.completed == 2
            && peer.errors.is_empty()
            && peer.connections.len() == 2,
        "response error raw peer did not own and join exactly two connections",
    )?;
    let gets = peer
        .connections
        .iter()
        .filter(|connection| connection.method == "GET")
        .collect::<Vec<_>>();
    let posts = peer
        .connections
        .iter()
        .filter(|connection| connection.method == "POST")
        .collect::<Vec<_>>();
    require(
        gets.len() == 1
            && posts.len() == 1
            && posts[0].initial_packet_bytes > 0
            && gets[0].downlink_peer_eof
            && gets[0].invalid_chunk_sent == (case == ResponseErrorCase::InvalidChunk),
        "response error did not follow the intended initial GET/POST and body failure",
    )?;
    require(
        counters.packet_attempts == 1
            && counters.packet_exact_acked == 1
            && counters.packet_retries == 0
            && counters.packet_failures == 0
            && counters.packet_active == 0
            && counters.ack_stopped == 0,
        "response error changed the LegacyRaw or initial Packet facts",
    )?;
    let expected = if case == ResponseErrorCase::SilentDeadline {
        VlessXhttpClientSessionError::DeadlineExceeded
    } else {
        VlessXhttpClientSessionError::Transport
    };
    require(
        observed.entered_before_deadline
            && observed.category == Some(expected)
            && observed.session_cancelled_at_return
            && !observed.request_cancelled,
        "automatic retirement replaced the original response error category",
    )?;
    require(
        observed.deadline_reached == (case == ResponseErrorCase::SilentDeadline),
        "response error did not occur on the intended side of the VLESS deadline",
    )?;
    if entry == ResponseErrorEntry::Read {
        require(
            observed.outward_read_kind == Some(io::ErrorKind::Other)
                && observed.source_read_kind == Some(io::ErrorKind::InvalidData)
                && observed
                    .source_read_message
                    .as_ref()
                    .is_some_and(|message| !message.is_empty())
                && observed.read_buffer_untouched == Some(true),
            "prevalidation read changed its wrapper, lost the original source or delivered invalid bytes",
        )?;
    }
    drop(TcpListener::bind(address)?);
    Ok(observed)
}

#[test]
fn native_owned_response_deadline_keeps_its_category_after_automatic_retirement() {
    let outcomes = (0..REPEATS)
        .map(|repeat| {
            run_response_error(
                ResponseErrorCase::SilentDeadline,
                ResponseErrorEntry::WaitResponse,
                repeat,
            )
        })
        .collect::<Vec<_>>();
    assert!(
        outcomes.iter().all(Result::is_ok),
        "response deadline classification failed (all repeats cleaned): {outcomes:?}"
    );
}

#[test]
fn native_owned_invalid_chunk_keeps_transport_category_and_read_source() {
    let outcomes = (0..REPEATS)
        .map(|repeat| {
            let response = run_response_error(
                ResponseErrorCase::InvalidChunk,
                ResponseErrorEntry::WaitResponse,
                repeat,
            );
            let read = run_response_error(
                ResponseErrorCase::InvalidChunk,
                ResponseErrorEntry::Read,
                repeat,
            );
            (response, read)
        })
        .collect::<Vec<_>>();
    assert!(
        outcomes
            .iter()
            .all(|(response, read)| response.is_ok() && read.is_ok()),
        "invalid chunk classification/source failed (all repeats cleaned): {outcomes:?}"
    );
}
