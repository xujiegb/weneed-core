// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Direct operation-deadline qualification using the real application entry.

use super::*;

fn deadline_fixture(io_budget: Duration, close_budget: Duration) -> (Fixture, PlatformNetwork) {
    let mut fixture = Fixture::new(&core(None, "direct"), io_budget);
    let platform = PlatformNetwork::new(
        Arc::new(AllowAllSocketPolicy),
        PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
    );
    fixture.driver = H1AsyncApplicationDriver::new(
        platform.clone(),
        H1AsyncApplicationPolicy::new(io_budget, close_budget).unwrap(),
    )
    .unwrap();
    (fixture, platform)
}

fn socket_destination(address: SocketAddr) -> Destination {
    Destination {
        port: address.port(),
        address: Address::Ipv4(std::net::Ipv4Addr::LOCALHOST),
    }
}

#[cfg(windows)]
fn pending_loopback_target() -> (socket2::Socket, SocketAddr) {
    // Windows' existing PlatformNetwork qualification uses this real SYN
    // pending condition: the local port is bound but never enters LISTEN.
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .unwrap();
    socket
        .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let address = socket.local_addr().unwrap().as_socket().unwrap();
    (socket, address)
}

#[cfg(windows)]
async fn observe_pending_connect(
    platform: &PlatformNetwork,
    finished: &AtomicBool,
    cancellation: &CancellationToken,
    cancel: bool,
) -> io::Result<Duration> {
    bounded(async {
        while platform.report().connects_started() == 0 {
            require(
                !finished.load(Ordering::SeqCst),
                "application ended before target connect",
            )?;
            tokio::task::yield_now().await;
        }
        let entered = Instant::now();
        // This is an observation interval on a real pending socket, not an
        // artificial I/O future. A prematurely completed connect fails below.
        sleep(Duration::from_millis(20)).await;
        require(
            !finished.load(Ordering::SeqCst),
            "non-listener connect was not pending",
        )?;
        require(
            platform.report().connects_completed() == 0,
            "pending target unexpectedly connected",
        )?;
        if cancel {
            cancellation.cancel();
        }
        Ok(entered.elapsed())
    })
    .await
}

#[cfg(windows)]
async fn pending_connect_case(cancel: bool) {
    let budget = Duration::from_millis(600);
    let header_delay = if cancel {
        Duration::from_millis(20)
    } else {
        Duration::from_millis(400)
    };
    let (fixture, platform) = deadline_fixture(budget, Duration::from_secs(1));
    let (target, target_address) = pending_loopback_target();
    let address = fixture.server.local_address();
    let cancellation = CancellationToken::new();
    let finished = AtomicBool::new(false);
    let setup = async {
        let downlink = WireDownlink::open(address, None).await?;
        let packet = wire_packet(socket_destination(target_address), None, &[]);
        post_packet(address, 0, &packet[..3]).await?;
        let application = fixture.application().await?;
        Ok::<_, io::Error>((downlink, packet, application))
    }
    .await;
    let result = match setup {
        Ok((downlink, packet, application)) => {
            let start = Instant::now();
            let application = async {
                let result = fixture
                    .driver
                    .handle(
                        Arc::clone(&fixture.service),
                        application,
                        cancellation.clone(),
                    )
                    .await;
                finished.store(true, Ordering::SeqCst);
                (result, start.elapsed())
            };
            let wire = async {
                sleep(header_delay).await;
                post_packet(address, 1, &packet[3..]).await?;
                let connect_started = Instant::now();
                Ok::<_, io::Error>((downlink.finish().await?, connect_started.elapsed()))
            };
            let (application, wire, pending) = tokio::join!(
                application,
                wire,
                observe_pending_connect(&platform, &finished, &cancellation, cancel),
            );
            Ok((application, wire, pending))
        }
        Err(error) => Err(error),
    };
    let network = platform.report();
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    drop(target);
    let rebound = TcpListener::bind(target_address).map(drop);
    eprintln!(
        "H1_ASYNC_PENDING_CONNECT cancel={cancel} result={result:?} platform={network:?} metrics={metrics:?} cleanup={cleanup:?} target_rebind={rebound:?}"
    );
    let (snapshot, _) = cleanup.unwrap();
    let ((application, elapsed), wire, pending) = result.unwrap();
    let (bytes, connect_elapsed) = wire.unwrap();
    assert_eq!(bytes, [] as [u8; 0]);
    pending.unwrap();
    rebound.unwrap();
    if cancel {
        assert!(matches!(
            application,
            Err(H1AsyncApplicationError::Cancelled)
        ));
        assert_eq!(snapshot.cancelled, 1);
        assert!(elapsed < Duration::from_millis(300));
    } else {
        assert!(matches!(
            application,
            Err(H1AsyncApplicationError::Timeout("target connect")
                | H1AsyncApplicationError::Platform(crate::PlatformNetworkError::DeadlineExceeded))
        ));
        assert!(elapsed >= budget.saturating_sub(Duration::from_millis(25)));
        assert!(elapsed < Duration::from_millis(800));
        assert!(
            connect_elapsed < Duration::from_millis(350),
            "connect restarted the full establishment budget: {connect_elapsed:?}"
        );
        assert_eq!(snapshot.failed, 1);
    }
    assert_eq!(snapshot.target_connect_attempts, 1);
    assert_eq!(snapshot.target_connect_failed, 1);
    assert_eq!(snapshot.target_connect_completed, 0);
    assert_eq!(snapshot.bytes_down, 0);
    assert_eq!(network.sockets_created(), 1);
    assert_eq!(network.sockets_protected(), 1);
    assert_eq!(network.sockets_bound(), 1);
    assert_eq!(network.connects_started(), 1);
    assert_eq!(network.connects_completed(), 0);
    // The outer select can cancel/drop the platform future before its own
    // failure event; the driver failure counter above remains authoritative.
    assert!(network.failures() <= 1);
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
async fn h1_async_real_pending_target_connect_cancellation_closes_without_success() {
    pending_connect_case(true).await;
}

#[cfg(windows)]
#[tokio::test(flavor = "current_thread")]
async fn h1_async_fragmented_header_and_real_connect_share_one_absolute_deadline() {
    pending_connect_case(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_blackhole_route_returns_blocked_without_success_or_target_connect() {
    let fixture = Fixture::new(&core(None, "blackhole"), IO_BUDGET);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let address = fixture.server.local_address();
    let workload = async {
        let downlink = WireDownlink::open(address, None).await?;
        let packet = wire_packet(socket_destination(target), None, &[]);
        post_packet(address, 0, &packet).await?;
        downlink.finish().await
    };
    let (wire, application) = tokio::join!(workload, fixture.serve(CancellationToken::new()));
    let unexpected_target = timeout(Duration::from_millis(20), listener.accept())
        .await
        .map(|result| {
            result.map(|(socket, peer)| {
                drop(socket);
                peer
            })
        });
    drop(listener);
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    evidence(
        "blackhole-policy",
        &byte_observation(&wire),
        &unexpected_target,
        &application,
        metrics,
        &cleanup,
    );
    let (snapshot, _) = cleanup.unwrap();
    assert_eq!(wire.unwrap(), [] as [u8; 0]);
    assert!(unexpected_target.is_err());
    assert_eq!(
        application.unwrap().unwrap(),
        XhttpVlessApplicationTermination::Blocked
    );
    assert_eq!(snapshot.target_connect_attempts, 0);
    assert_eq!(snapshot.target_connect_completed, 0);
    assert_eq!(snapshot.bytes_down, 0);
    assert_eq!(snapshot.completed, 1);
    assert_eq!(snapshot.failed, 0);
}

const CLOSE_FILL: [u8; 4096] = [0x53; 4096];

#[derive(Default)]
struct CloseWriteState {
    active: AtomicBool,
    completed: AtomicUsize,
    pending: AtomicUsize,
}

#[derive(Clone, Copy, Debug)]
struct CloseWriteSnapshot {
    active: bool,
    completed: usize,
    pending: usize,
}

impl CloseWriteState {
    fn snapshot(&self) -> CloseWriteSnapshot {
        CloseWriteSnapshot {
            active: self.active.load(Ordering::SeqCst),
            completed: self.completed.load(Ordering::SeqCst),
            pending: self.pending.load(Ordering::SeqCst),
        }
    }
}

struct CloseWriteGuard<'a>(&'a AtomicBool);

impl Drop for CloseWriteGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

async fn fill_close_sink(
    control: &crate::XhttpH2ApplicationDownlink,
    start: &CancellationToken,
    state: &CloseWriteState,
) -> Result<usize, RealityH2ReliableDownlinkRegistryError> {
    start.cancelled().await;
    for completed in 0..32 {
        state.active.store(true, Ordering::SeqCst);
        let guard = CloseWriteGuard(&state.active);
        let write = control.write(Bytes::from_static(&CLOSE_FILL));
        tokio::pin!(write);
        let result = std::future::poll_fn(|context| {
            let result = write.as_mut().poll(context);
            if result.is_pending() {
                state.pending.fetch_add(1, Ordering::SeqCst);
            }
            result
        })
        .await;
        drop(guard);
        result?;
        state.completed.store(completed + 1, Ordering::SeqCst);
    }
    Ok(32)
}

#[derive(Debug)]
struct CloseHoldObservation {
    occupied: usize,
    capacity: usize,
    write: CloseWriteSnapshot,
}

struct CloseSignals {
    established: oneshot::Receiver<()>,
    application_done: oneshot::Receiver<()>,
    target_finish: oneshot::Sender<()>,
}

async fn hold_close_sink(
    gate: &crate::xhttp_h1_test_hooks::DownlinkConsumeGate,
    signals: CloseSignals,
    start: &CancellationToken,
    state: &CloseWriteState,
    cancellation: &CancellationToken,
) -> io::Result<CloseHoldObservation> {
    let result = bounded(async {
        signals.established.await.map_err(diagnostic)?;
        gate.pause();
        start.cancel();
        gate.wait_entered().await;
        let observation = loop {
            let write = state.snapshot();
            if let Some((occupied, capacity)) = gate.queue_occupancy()
                && occupied == capacity
                && capacity > 0
                && write.active
                && write.completed > 0
                && write.pending > 0
            {
                break CloseHoldObservation {
                    occupied,
                    capacity,
                    write,
                };
            }
            tokio::task::yield_now().await;
        };
        eprintln!("H1_ASYNC_OUTER_CLOSE actual_stalled_sink={observation:?}");
        signals
            .target_finish
            .send(())
            .map_err(|()| diagnostic("close target ended before injection"))?;
        // The gate stays closed until handle itself returns. Releasing it to
        // help close succeed would invalidate this outer-timeout qualification.
        signals.application_done.await.map_err(diagnostic)?;
        Ok(observation)
    })
    .await;
    if result.is_err() {
        cancellation.cancel();
    }
    start.cancel(); // Also joins a filler whose setup never became ready.
    gate.release();
    result
}

async fn outer_close_target(
    listener: tokio::net::TcpListener,
    finish: oneshot::Receiver<()>,
    primary_timeout: bool,
) -> io::Result<Vec<u8>> {
    bounded(async {
        let (mut socket, _) = listener.accept().await?;
        finish.await.map_err(diagnostic)?;
        if !primary_timeout {
            socket.shutdown().await?;
        }
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).await?;
        require(
            timeout(Duration::from_millis(20), listener.accept())
                .await
                .is_err(),
            "outer-close target redialed",
        )?;
        Ok(bytes)
    })
    .await
}

struct CloseApplication {
    application: XhttpH1VlessApplication,
    control: crate::XhttpH2ApplicationDownlink,
    downlink: WireDownlink,
}

async fn prepare_outer_close(
    fixture: &Fixture,
    target: SocketAddr,
) -> io::Result<CloseApplication> {
    let address = fixture.server.local_address();
    let downlink = WireDownlink::open(address, None).await?;
    let packet = wire_packet(socket_destination(target), None, &[]);
    post_packet(address, 0, &packet).await?;
    let application = fixture.application().await?;
    let crate::xhttp_h1_application_router::XhttpH1VlessApplicationInner::Reliable(application) =
        application.into_inner()
    else {
        return Err(diagnostic(
            "close qualification requires reliable application",
        ));
    };
    let control = application.downlink();
    Ok(CloseApplication {
        application: XhttpH1VlessApplication::reliable(application),
        control,
        downlink,
    })
}

struct CloseRunEvidence {
    application: ApplicationResult,
    wire: io::Result<Vec<u8>>,
    target: io::Result<Vec<u8>>,
    filler: Result<usize, RealityH2ReliableDownlinkRegistryError>,
    hold: io::Result<CloseHoldObservation>,
    actor: Result<crate::ReliableDownlinkServerTermination, tokio::time::error::Elapsed>,
    final_write: CloseWriteSnapshot,
}

async fn run_outer_close(
    fixture: &Fixture,
    gate: &crate::xhttp_h1_test_hooks::DownlinkConsumeGate,
    prepared: CloseApplication,
    listener: tokio::net::TcpListener,
    primary_timeout: bool,
) -> CloseRunEvidence {
    let CloseApplication {
        application,
        control,
        mut downlink,
    } = prepared;
    let actor = control.server_for_test();
    let cancellation = CancellationToken::new();
    let start = CancellationToken::new();
    let state = CloseWriteState::default();
    let (established_tx, established) = oneshot::channel();
    let (done_tx, application_done) = oneshot::channel();
    let (target_finish, target_rx) = oneshot::channel();
    let wire = async {
        let response = downlink.data(2).await?;
        require(response == [0, 0], "outer-close VLESS response changed")?;
        established_tx
            .send(())
            .map_err(|()| diagnostic("outer-close coordinator ended"))?;
        downlink.finish_aborted().await
    };
    let application = async {
        let result = fixture
            .driver
            .handle(
                Arc::clone(&fixture.service),
                application,
                cancellation.clone(),
            )
            .await;
        let _ = done_tx.send(());
        result
    };
    let signals = CloseSignals {
        established,
        application_done,
        target_finish,
    };
    let (application, wire, target, filler, hold) = tokio::join!(
        application,
        wire,
        outer_close_target(listener, target_rx, primary_timeout),
        fill_close_sink(&control, &start, &state),
        hold_close_sink(gate, signals, &start, &state, &cancellation),
    );
    gate.release();
    let actor = timeout(IO_BUDGET, actor.wait_terminated()).await;
    CloseRunEvidence {
        application,
        wire,
        target,
        filler,
        hold,
        actor,
        final_write: state.snapshot(),
    }
}

fn assert_outer_close_result(
    result: CloseRunEvidence,
    snapshot: H1AsyncApplicationSnapshot,
    primary_timeout: bool,
) {
    let hold = result.hold.unwrap();
    assert_eq!(hold.occupied, hold.capacity);
    assert!(hold.capacity > 0 && hold.write.active && hold.write.pending > 0);
    assert!(hold.write.completed > 0);
    assert!(!result.final_write.active);
    assert!(matches!(
        result.filler,
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed
            | RealityH2ReliableDownlinkRegistryError::Server(
                crate::RealityH2ReliableDownlinkServerError::ActorUnavailable
                    | crate::RealityH2ReliableDownlinkServerError::Cancelled
            ))
    ));
    assert!(matches!(
        result.actor.unwrap(),
        crate::ReliableDownlinkServerTermination::Closed
            | crate::ReliableDownlinkServerTermination::Cancelled
    ));
    let H1AsyncApplicationError::Cleanup { primary, terminal } = result.application.unwrap_err()
    else {
        panic!("outer close failure was not preserved as Cleanup");
    };
    assert!(matches!(
        *terminal,
        H1AsyncApplicationError::Timeout("application close")
    ));
    if primary_timeout {
        assert!(
            matches!(primary.as_deref(), Some(H1AsyncApplicationError::Lifecycle(XhttpVlessApplicationError::Direction { source: XhttpVlessDirectionError::Io(error), .. })) if error.kind() == io::ErrorKind::TimedOut)
        );
    } else {
        assert!(primary.is_none());
    }
    assert_eq!(result.target.unwrap(), [] as [u8; 0]);
    assert!(result.wire.unwrap().iter().all(|byte| *byte == 0x53));
    assert_eq!(snapshot.timeouts, if primary_timeout { 2 } else { 1 });
    assert_eq!(snapshot.failed, 1);
    assert_eq!(snapshot.completed, 0);
    assert_eq!(snapshot.cancelled, 0);
    assert_eq!(snapshot.target_connect_attempts, 1);
    assert_eq!(snapshot.target_connect_completed, 1);
    assert_eq!(snapshot.bytes_up, 0);
    assert_eq!(snapshot.bytes_down, 0);
    assert!(snapshot.close_nanos >= 30_000_000 && snapshot.close_nanos < 300_000_000);
}

async fn outer_close_case(primary_timeout: bool) {
    let (fixture, _) = deadline_fixture(Duration::from_millis(500), Duration::from_millis(40));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let gate = fixture
        .server
        .install_downlink_consume_gate_for_test("async-test");
    let result = match prepare_outer_close(&fixture, target).await {
        Ok(prepared) => {
            Ok(run_outer_close(&fixture, &gate, prepared, listener, primary_timeout).await)
        }
        Err(error) => {
            drop(listener);
            Err(error)
        }
    };
    gate.release();
    let metrics = fixture.driver.snapshot();
    let cleanup = fixture.shutdown().await;
    let main = result.as_ref().map(|result| {
        (
            byte_observation(&result.wire),
            &result.hold,
            &result.filler,
            &result.actor,
            result.final_write,
        )
    });
    let target = result
        .as_ref()
        .map(|result| byte_observation(&result.target));
    let application = result.as_ref().map(|result| &result.application);
    evidence(
        &format!("outer-close primary_timeout={primary_timeout}"),
        &main,
        &target,
        &application,
        metrics,
        &cleanup,
    );
    let (snapshot, _) = cleanup.unwrap();
    assert_outer_close_result(result.unwrap(), snapshot, primary_timeout);
    assert_eq!(gate.queue_occupancy(), None);
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_outer_close_timeout_after_eof_is_cleanup_failure_and_actor_exits() {
    outer_close_case(false).await;
}

#[tokio::test(flavor = "current_thread")]
async fn h1_async_outer_close_timeout_preserves_original_read_timeout_and_actor_exits() {
    outer_close_case(true).await;
}
