// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real Core lifecycle controls; no direct connector is relabelled as Core.
use super::*;
use crate::core_host_h2_native::NativeH2CoreTestFault;
use crate::socks_listener::SyncSessionCompletionProbe;
use crate::{CoreControl, CoreInstance, CoreInstanceBuilder, CoreStartFailure, PreparedCorePlan};
use std::sync::Barrier;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn prepared_at(
    mode: &str,
    socks: SocketAddr,
    server: SocketAddr,
) -> io::Result<(PreparedCorePlan, crate::PlatformNetwork, Arc<AtomicUsize>)> {
    let json = fixture::core_config_json(mode, socks, server, CoreAuth::Password, false);
    let network = fixture::core_platform(false);
    let calls = Arc::new(AtomicUsize::new(0));
    let prepared = fixture::prepare_core(
        parse_core_config_json(&json).map_err(fail)?,
        CoreBuilder::Injected,
        network.clone(),
        Arc::clone(&calls),
    )
    .map_err(fail)?;
    Ok((prepared, network, calls))
}

fn released(report: &CoreRunReport) -> io::Result<()> {
    let native = report
        .native_h2_socks()
        .ok_or_else(|| fail("Native H2 owner report missing"))?;
    let s = native.snapshot;
    require(
        native.resource_cleanup_clean
            && report.cleanup_failures().is_empty()
            && !native.frontend_drain.timed_out()
            && !native.shutdown_bound_exceeded,
        "primary failure left a cleanup failure",
    )?;
    require(
        !s.owner_alive
            && !s.listener_alive
            && s.active == 0
            && s.handshakes == 0
            && s.sockets == 0
            && s.reserved_active == 0
            && s.reserved_handshakes == 0
            && s.tasks_started == s.tasks_finished
            && s.tasks_started == s.tasks_joined
            && s.frontend_tasks == 0
            && s.session_future_bytes == 0
            && s.relay_socket_reads_pending == 0
            && s.relay_socket_writes_pending == 0
            && s.tasks_aborted == 0
            && s.task_panics == 0,
        "original frontend/socket/permit/future owners remain",
    )?;
    require(
        s.driver.worker_threads == 0
            && s.driver.tasks == 0
            && s.driver.sessions == 0
            && s.driver.admissions == 0
            && s.driver.endpoints == 0
            && s.driver.timer_subscriptions == 0
            && !s.driver.timer_helper_alive
            && s.auth.worker_alive == 0
            && s.auth.queued == 0
            && s.auth.active == 0
            && s.auth.submitted == s.auth.finished,
        "original driver/timer/auth owners remain",
    )?;
    require(
        native.endpoint.as_ref().is_none_or(|endpoint| {
            endpoint.parent.is_quiescent()
                && endpoint.sessions_remaining == 0
                && endpoint.admissions_remaining == 0
                && endpoint.close_errors == 0
                && !endpoint.shutdown_bound_exceeded
        }),
        "original endpoint/parent owners remain",
    )
}

fn same_terminal(control: &CoreControl, report: &Arc<CoreRunReport>) -> io::Result<()> {
    let waited = control.wait().map_err(fail)?;
    let stopped = control.shutdown_and_wait().map_err(fail)?;
    require(
        Arc::ptr_eq(report, &waited) && Arc::ptr_eq(report, &stopped),
        "retained control changed terminal Arc identity",
    )
}

#[test]
#[ignore = "three-mode real Core rollback: four acquisition faults, occupied bind and supervisor failure"]
fn native_h2_core_startup_rollback_preserves_primary_and_releases_every_owner() -> io::Result<()> {
    let mut completed = 0;
    for mode in MODES {
        for phase in [
            NativeH2CoreTestFault::AfterDriver,
            NativeH2CoreTestFault::AfterAuth,
            NativeH2CoreTestFault::AfterEndpoint,
            NativeH2CoreTestFault::AfterBind,
        ] {
            let sentinel = reservation()?;
            sentinel.set_nonblocking(true)?;
            let reserved = reservation()?;
            let address = reserved.local_addr()?;
            let (prepared, network, calls) = prepared_at(mode, address, sentinel.local_addr()?)?;
            let prepared = prepared.with_native_h2_test_fault(phase);
            let control = prepared.control();
            drop(reserved);
            let error = prepared
                .start()
                .expect_err("registered native startup panic must fail");
            let report = error.report();
            eprintln!("H2_CORE24_ROLLBACK|mode={mode}|phase={phase:?}|report={report:?}");
            released(report)?;
            assert_startup_acquisition(report, phase)?;
            same_terminal(&control, report)?;
            no_outbound(&sentinel)?;
            require(
                network.report() == PlatformNetworkReport::default()
                    && calls.load(Ordering::Acquire) == 0,
                "rollback performed outbound I/O or DNS",
            )?;
            drop(TcpListener::bind(address)?);
            completed += 1;
        }
        for supervisor in [false, true] {
            let sentinel = reservation()?;
            sentinel.set_nonblocking(true)?;
            let reserved = reservation()?;
            let address = reserved.local_addr()?;
            let (prepared, network, calls) = prepared_at(mode, address, sentinel.local_addr()?)?;
            let control = prepared.control();
            // A live reservation forces the real bind failure deterministically.
            let held = if supervisor {
                drop(reserved);
                None
            } else {
                Some(reserved)
            };
            let error = if supervisor {
                prepared.start_with_test_supervisor_failure()
            } else {
                prepared.start()
            }
            .expect_err("registered bind/supervisor failure must fail startup");
            let report = error.report();
            eprintln!("H2_CORE24_ROLLBACK|mode={mode}|supervisor={supervisor}|report={report:?}");
            released(report)?;
            require(!report.is_clean(), "failed startup became clean")?;
            let native = report.native_h2_socks().unwrap();
            require(
                native.snapshot.owner_panics == 0
                    && native.driver.is_some()
                    && native.auth.is_some()
                    && native.endpoint.is_some(),
                "bind/supervisor acquisition or panic classification changed",
            )?;
            if supervisor {
                require(
                    report.start_failure()
                        == Some(CoreStartFailure::SupervisorThread {
                            kind: io::ErrorKind::Other,
                        })
                        && native.clean
                        && native.exit_error.is_none(),
                    "supervisor primary and successful rollback conflated",
                )?;
            } else {
                require(
                    report.start_failure()
                        == Some(CoreStartFailure::NativeH2Socks {
                            kind: io::ErrorKind::AddrInUse,
                        })
                        && native.exit_error == Some(io::ErrorKind::AddrInUse),
                    "occupied bind was not the original failure",
                )?;
            }
            same_terminal(&control, report)?;
            no_outbound(&sentinel)?;
            require(
                network.report() == PlatformNetworkReport::default()
                    && calls.load(Ordering::Acquire) == 0,
                "bind/supervisor rollback entered outbound",
            )?;
            drop(held);
            drop(TcpListener::bind(address)?);
            completed += 1;
        }
    }
    require(completed == 18, "rollback population changed")?;
    eprintln!("H2_CORE24_ROLLBACK_PASS|modes=3|cases={completed}|outbound_connections=0");
    Ok(())
}

#[derive(Debug)]
struct TargetRecord {
    ordinal: usize,
    uplink: Vec<u8>,
    downlink: usize,
    eof: bool,
}
struct PairTarget {
    address: SocketAddr,
    stop: weneed_reality_server_flight::CancellationToken,
    worker: Option<std::thread::JoinHandle<io::Result<Vec<TargetRecord>>>>,
}
impl PairTarget {
    fn start(mode: &'static str) -> io::Result<Self> {
        let listener = reservation()?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let stop = weneed_reality_server_flight::CancellationToken::new();
        let worker_stop = stop.clone();
        let worker = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener)?;
                let mut records = Vec::new();
                for ordinal in 0..2 {
                    let operation = async {
                        let (mut socket, _) = listener.accept().await?;
                        let mut uplink = vec![0; CORE_UPLINK.len()];
                        socket.read_exact(&mut uplink).await?;
                        require(uplink == CORE_UPLINK, "fallback target bytes differ")?;
                        if mode != "packet-up" {
                            require(socket.read(&mut [0; 1]).await? == 0, "stream target missing original upload EOF")?;
                        }
                        socket.write_all(CORE_DOWNLINK).await?;
                        socket.shutdown().await?;
                        if mode == "packet-up" {
                            require(socket.read(&mut [0; 1]).await? == 0, "packet target missing full-session EOF")?;
                        }
                        Ok::<_, io::Error>(TargetRecord { ordinal, uplink, downlink: CORE_DOWNLINK.len(), eof: true })
                    };
                    let record = tokio::select! {
                        biased;
                        () = worker_stop.cancelled() => return Err(fail("failed pair target cleanup")),
                        result = tokio::time::timeout(IO, operation) => result.map_err(fail)??,
                    };
                    records.push(record);
                }
                Ok(records)
            })
        });
        Ok(Self {
            address,
            stop,
            worker: Some(worker),
        })
    }
    fn finish(mut self, failed: bool) -> io::Result<Vec<TargetRecord>> {
        if failed {
            self.stop.cancel();
        }
        self.worker
            .take()
            .unwrap()
            .join()
            .map_err(|_| fail("pair target owner panicked"))?
    }
}
impl Drop for PairTarget {
    fn drop(&mut self) {
        self.stop.cancel();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn repeated_shutdown(core: CoreInstance, control: &CoreControl) -> io::Result<Arc<CoreRunReport>> {
    let barrier = Arc::new(Barrier::new(3));
    let mut waiters = Vec::new();
    for _ in 0..2 {
        let control = control.clone();
        let barrier = Arc::clone(&barrier);
        waiters.push(thread::spawn(move || {
            barrier.wait();
            control.shutdown_and_wait()
        }));
    }
    barrier.wait();
    let report = core.shutdown().map_err(fail);
    let joined: Vec<_> = waiters
        .into_iter()
        .map(|waiter| {
            waiter
                .join()
                .map_err(|_| fail("shutdown waiter panicked"))
                .and_then(|result| result.map_err(fail))
        })
        .collect();
    eprintln!("H2_CORE24_REPEATED_SHUTDOWN|owner={report:?}|waiters={joined:?}");
    let report = report?;
    for waiter in joined {
        require(
            Arc::ptr_eq(&report, &waiter?),
            "concurrent shutdown changed final Arc",
        )?;
    }
    same_terminal(control, &report)?;
    Ok(report)
}

fn start_mode(
    json: &str,
    held: TcpListener,
    mode: CoreSocksExecutionMode,
    completion: Option<Arc<SyncSessionCompletionProbe>>,
) -> io::Result<(CoreInstance, CoreControl, Arc<AtomicUsize>)> {
    struct NoDns(Arc<AtomicUsize>);
    impl weneed_routing_core::Resolver for NoDns {
        fn lookup(
            &self,
            _: &weneed_routing_core::DomainName,
            _: weneed_routing_core::ResolveQuery,
        ) -> Result<Vec<IpAddr>, weneed_routing_core::ResolveError> {
            self.0.fetch_add(1, Ordering::Acquire);
            Err(weneed_routing_core::ResolveError::failed(
                "Core24 literal-only fixture",
            ))
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let prepared = CoreInstanceBuilder::new(
        parse_core_config_json(json).map_err(fail)?,
        NoDns(calls.clone()),
        weneed_routing_core::FirstAddress,
        fixture::core_platform(false),
        fixture::core_policy()?,
    )
    .with_vless_client(fixture::core_security()?)
    .with_socks_execution_mode(mode)
    .prepare()
    .map_err(fail)?;
    let prepared = if let Some(observer) = completion {
        prepared.with_sync_test_completion(observer)
    } else {
        prepared
    };
    let control = prepared.control();
    drop(held);
    Ok((prepared.start().map_err(fail)?, control, calls))
}

#[test]
#[ignore = "three-mode real same-config same-port Native to Sync business and concurrent repeated Core shutdown"]
fn native_h2_core_repeated_shutdown_then_explicit_same_port_sync_business() -> io::Result<()> {
    let mut completed = 0;
    for mode in MODES {
        let target = PairTarget::start(mode)?;
        let fixture = Fixture::start_external_target(mode, target.address)?;
        let held = reservation()?;
        let address = held.local_addr()?;
        let mut json = fixture.core_config(address, CoreAuth::NoAuth, false);
        configure_shared_packet(mode, &mut json)?;
        let case = FALLBACK_CASE;
        let outcome = (|| -> io::Result<()> {
            let (native, control, calls) = start_mode(
                &json,
                held,
                CoreSocksExecutionMode::NativeH2Experimental,
                None,
            )?;
            let business = exchange(address, target.address, mode, case);
            let settled = if business.is_ok() {
                wait_sessions(&control, 1)
            } else {
                Ok(())
            };
            let report = repeated_shutdown(native, &control);
            let records = control.drain_native_h2_socks_sessions();
            eprintln!(
                "H2_CORE24_NATIVE|mode={mode}|business={business:?}|settled={settled:?}|report={report:?}|records={records:?}"
            );
            let peer = business?;
            settled?;
            let report = report?;
            owners(&report, 1)?;
            require(
                records.len() == 1 && calls.load(Ordering::Acquire) == 0,
                "Native record/DNS population invalid",
            )?;
            successful_record(&records[0], peer, mode, case)?;
            require(
                control
                    .native_h2_socks_memory_snapshot()
                    .is_some_and(|memory| memory.queue_len == 0),
                "Native queue did not drain",
            )?;
            // Rebinding proves the original Core listener is released. The JSON
            // remains byte-identical; no implicit runtime fallback is involved.
            let held = TcpListener::bind(address)?;
            let completion = Arc::new(SyncSessionCompletionProbe::default());
            let (sync, sync_control, calls) = start_mode(
                &json,
                held,
                CoreSocksExecutionMode::Sync,
                Some(Arc::clone(&completion)),
            )?;
            let business = exchange(address, target.address, mode, case);
            let sync_completed = match &business {
                Ok(peer) => {
                    completion
                        .wait_peer(*peer, Instant::now() + IO)
                        .and_then(|completed| {
                            assert_sync_completion(&completed)?;
                            Ok(completed)
                        })
                }
                Err(_) => Err(fail("no completion qualification after failed business")),
            };
            let shutdown_phase_started = Instant::now();
            // Multiple shutdown qualification begins only after the real worker
            // return/counter/permit event. Timeout/error uses failure cleanup.
            let sync_report = if sync_completed.is_ok() {
                repeated_shutdown(sync, &sync_control)
            } else {
                sync.shutdown().map_err(fail)
            };
            eprintln!(
                "H2_CORE24_SYNC|mode={mode}|business={business:?}|completed={sync_completed:?}|shutdown_phase_started={shutdown_phase_started:?}|report={sync_report:?}"
            );
            business?;
            let completed = sync_completed?;
            require(
                completed.completed_at <= shutdown_phase_started,
                "Sync shutdown preceded actual completion",
            )?;
            let sync_report = sync_report?;
            assert_sync_fallback_report(&sync_report, &calls)?;
            drop(TcpListener::bind(address)?);
            Ok(())
        })();
        let targets = target.finish(outcome.is_err());
        let server = fixture.finish();
        eprintln!(
            "H2_CORE24_FALLBACK_PAIR|mode={mode}|outcome={outcome:?}|targets={targets:?}|server={server:?}|shared_server_terminal_scope=pair"
        );
        outcome?;
        let targets = targets?;
        assert_fallback_targets(&targets)?;
        let server = server?;
        assert_fallback_server(&server)?;
        completed += 2;
    }
    require(completed == 6, "fallback population changed")?;
    eprintln!(
        "H2_CORE24_FALLBACK_PASS|modes=3|real_core_sessions={completed}|native_then_sync_pairs=3|same_config_same_port=true"
    );
    Ok(())
}

fn assert_startup_acquisition(
    report: &CoreRunReport,
    phase: NativeH2CoreTestFault,
) -> io::Result<()> {
    let native = report.native_h2_socks().unwrap();
    require(
        !report.is_clean()
            && report.start_failure()
                == Some(CoreStartFailure::NativeH2Socks {
                    kind: io::ErrorKind::Other,
                })
            && native.snapshot.owner_panics == 1
            && native.exit_error == Some(io::ErrorKind::Other),
        "original startup panic was reclassified",
    )?;
    require(
        native.driver.is_some()
            && native.auth.is_some() == (phase != NativeH2CoreTestFault::AfterDriver)
            && native.endpoint.is_some()
                == matches!(
                    phase,
                    NativeH2CoreTestFault::AfterEndpoint | NativeH2CoreTestFault::AfterBind
                ),
        "actual acquisition boundary was not preserved",
    )?;
    Ok(())
}

fn configure_shared_packet(mode: &str, json: &mut String) -> io::Result<()> {
    if mode == "packet-up" {
        let marker = "\"scStreamUpServerSecs\":20";
        require(
            json.matches(marker).count() == 1,
            "single shared packet configuration expected",
        )?;
        *json = json.replace(
            marker,
            "\"scStreamUpServerSecs\":20,\"xmux\":{\"hMaxRequestTimes\":1000000}",
        );
    }
    Ok(())
}

fn assert_sync_fallback_report(sync_report: &CoreRunReport, calls: &AtomicUsize) -> io::Result<()> {
    require(
        sync_report.is_clean()
            && sync_report.socks_execution_mode() == CoreSocksExecutionMode::Sync
            && sync_report.listeners().len() == 1
            && sync_report.vless_endpoints().len() == 1
            && sync_report.dispatcher().established() == 1
            && calls.load(Ordering::Acquire) == 0,
        "explicit Sync business did not finish through its original Core",
    )?;
    let listener = sync_report.listeners()[0].report();
    let counts = listener.report();
    let endpoint = sync_report.vless_endpoints()[0].report();
    require(
        counts.accepted() == 1
            && counts.completed() == 1
            && counts.failed() == 0
            && counts.cancelled() == 0
            && counts.pending() == 0
            && counts.active() == 0
            && counts.panicked() == 0
            && !listener.shutdown_bound_exceeded()
            && endpoint.sessions_aborted() == 0
            && endpoint.parent_workers_remaining() == 0
            && endpoint.worker_join_error().is_none(),
        "Sync listener/session/parent owners incomplete",
    )?;
    Ok(())
}

fn assert_fallback_targets(targets: &[TargetRecord]) -> io::Result<()> {
    require(
        targets.len() == 2
            && targets.iter().enumerate().all(|(index, target)| {
                target.ordinal == index
                    && target.uplink == CORE_UPLINK
                    && target.downlink == CORE_DOWNLINK.len()
                    && target.eof
            }),
        "real target bytes/EOF population invalid",
    )?;
    Ok(())
}

fn assert_fallback_server(server: &fixture::FixtureReport) -> io::Result<()> {
    require(
        server.server.server().is_some_and(|physical| {
            physical.handshake_failures() == 0
                && physical.authenticated_failed() == 0
                && physical.fallback_started() == 0
                && physical.worker_panics() == 0
        }),
        "normal fallback Reality owner failed",
    )?;
    let h2 = server.server.h2();
    require(
        h2.parents_failed() == 0
            && h2.legacy_failures() == 0
            && h2.application_dispatch_failures() == 0
            && h2.requests_aborted() == 0
            && h2.drain_timeouts() == 0
            && h2.completed_requests() == h2.accepted_requests(),
        "normal fallback H2 request/parent owner failed",
    )?;
    require(
        server.targets == 0
            && server.server.endpoint().is_some_and(|endpoint| {
                endpoint.applications_received() == 2
                    && endpoint.application_failures() == 0
                    && endpoint.application_cleanup_failures() == 0
                    && endpoint.application_panics() == 0
                    && endpoint.applications_aborted_on_shutdown() == 0
                    && !endpoint.shutdown_timed_out()
            })
            && server.server.h2().route_failures() == 0
            && server.server.h2().request_panics() == 0,
        "normal fallback shared server did not join cleanly",
    )?;
    Ok(())
}

const FALLBACK_CASE: BusinessCase = BusinessCase {
    name: "same-port-fallback",
    auth: CoreAuth::NoAuth,
    wire: Wire::Combined,
    banner: false,
    builder: CoreBuilder::Injected,
};

fn assert_sync_completion(completed: &crate::socks_listener::SyncSessionCompletion) -> io::Result<()> {
    require(
        completed.inbound_index == 0
            && completed.accepted_sequence == 0
            && !completed.panicked
            && completed.terminal
                == Some(Ok(crate::SocksSessionTermination::EndOfStream)),
        "original Sync session did not return normal completion",
    )
}
