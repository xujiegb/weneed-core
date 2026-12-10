// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H2-only wiring deltas; parent isolation47 supplies original real fixtures.
use super::*;
use crate::core_h2_admission50::{Kind, Phase, Probe};
use crate::core_host_h2_native::NativeH2CoreTestFault;
use crate::{CoreControl, CoreNativeH2SocksSnapshot};
use weneed_reality_server_flight::CancellationToken;
use std::task::Poll;

async fn state(
    control: &CoreControl,
    predicate: impl Fn(CoreNativeH2SocksSnapshot) -> bool,
    deadline: Instant,
) -> io::Result<CoreNativeH2SocksSnapshot> {
    bounded(deadline, async {
        loop {
            let s = control
                .native_h2_socks_snapshot()
                .ok_or_else(|| fail("missing original Core observer"))?;
            if predicate(s) {
                return Ok(s);
            }
            tokio::time::sleep(POLL).await;
        }
    })
    .await
}
fn zero(report: &CoreRunReport, panics: usize) -> io::Result<()> {
    let n = report
        .native_h2_socks()
        .ok_or_else(|| fail("missing final Native H2 owner"))?;
    let s = n.snapshot;
    require(
        n.resource_cleanup_clean
            && !n.frontend_drain.timed_out()
            && !n.shutdown_bound_exceeded
            && n.exit_error.is_none()
            && n.driver_shutdown_error.is_none(),
        "Core resource/driver cleanup failed",
    )?;
    require(
        !s.owner_alive
            && !s.listener_alive
            && s.owner_panics == 0
            && s.task_panics == panics
            && s.tasks_aborted == 0
            && s.tasks_started == s.tasks_finished
            && s.tasks_started == s.tasks_joined
            && s.active == 0
            && s.handshakes == 0
            && s.sockets == 0
            && s.reserved_active == 0
            && s.reserved_handshakes == 0
            && s.frontend_tasks == 0
            && s.session_future_bytes == 0
            && s.relay_socket_reads_pending == 0
            && s.relay_socket_writes_pending == 0
            && s.records_dropped == 0,
        "frontend task/permit/socket/Q2 ownership mismatch",
    )?;
    require(
        s.driver.worker_threads == 0
            && s.driver.sessions == 0
            && s.driver.tasks == 0
            && s.driver.admissions == 0
            && s.driver.endpoints == 0
            && s.driver.timer_subscriptions == 0
            && !s.driver.timer_helper_alive
            && s.auth.active == 0
            && s.auth.queued == 0
            && s.auth.worker_alive == 0
            && s.auth.submitted == s.auth.finished,
        "driver/auth/timer owners remain",
    )?;
    require(
        n.endpoint.as_ref().is_some_and(|e| {
            e.parent.is_quiescent()
                && e.sessions_remaining == 0
                && e.admissions_remaining == 0
                && e.close_errors == 0
                && !e.shutdown_bound_exceeded
        }),
        "endpoint/parent owners remain",
    )
}
fn probe_done(probe: &Probe) -> io::Result<()> {
    require(
        !probe.invalid() && probe.active_loans() == 0,
        "test loan owner leaked or observation overflowed",
    )
}

#[test]
#[ignore = "one H2 Core original H2048 permit saturation with explicit loans; peer EOF wake plus original 3s handshake deadline"]
fn native_h2_core_handshake_permit_release_and_original_deadline() -> io::Result<()> {
    let sentinel = reservation()?;
    sentinel.set_nonblocking(true)?;
    let reserved = reservation()?;
    let address = reserved.local_addr()?;
    let json = handshake_fixture_json(address, sentinel.local_addr()?);
    let StartedCore {
        core,
        control,
        network,
        resolver_calls,
        ..
    } = fixture::start_core(&json, reserved, CoreBuilder::Injected)?;
    let probe = control.admission50_probe(false)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let traffic = runtime.block_on(async {
        let deadline = Instant::now() + IO;
        probe.installed(Kind::FrontendHandshake, deadline).await?;
        let mut held = Vec::new();
        let mut first = AsyncStream::connect(address).await?;
        first.write_all(&[5]).await?;
        held.push(first);
        state(&control, |s| s.handshakes == 1, deadline).await?;
        let loan = probe.loan_available(Kind::FrontendHandshake)?;
        let actual = 2048usize
            .checked_sub(loan.count)
            .ok_or_else(|| fail("loan exceeds original H2048"))?;
        require(
            (1..=2).contains(&actual),
            "unexpected original accept reservation population",
        )?;
        for _ in 1..actual {
            let mut socket = AsyncStream::connect(address).await?;
            socket.write_all(&[5]).await?;
            held.push(socket);
        }
        wait_handshake_accepted(&control, actual, deadline).await?;
        let taken = probe
            .snapshot()
            .into_iter()
            .find(|e| e.phase == Phase::LoanTaken)
            .unwrap()
            .at;
        let pending = probe
            .wait(Kind::FrontendHandshake, Phase::Pending, taken, deadline)
            .await?;
        let mut queued = AsyncStream::connect(address).await?;
        let queued_peer = queued.local_addr()?;
        offer_backlog(&mut queued, &pending, &control, actual, loan.count).await?;
        let released_at = Instant::now();
        let released_peer = held.last().unwrap().local_addr()?;
        held.pop().unwrap().shutdown().await?;
        let ready = complete_backlog(&mut queued, &probe, &pending, released_at, deadline).await?;
        drop(queued);
        for mut socket in held {
            socket.shutdown().await?;
        }
        drop(loan);
        wait_handshake_released(&control, actual, deadline).await?;
        // A newly admitted incomplete handshake uses its original 3s budget;
        // this is not a timeout attached to the pre-accept permit wait.
        let mut expiring = AsyncStream::connect(address).await?;
        let expiry_peer = expiring.local_addr()?;
        expiring.write_all(&[5]).await?;
        read_eof(&mut expiring).await?;
        drop(expiring);
        wait_handshake_expired(&control, actual, deadline).await?;
        Ok::<_, io::Error>((
            actual,
            queued_peer,
            released_peer,
            expiry_peer,
            pending,
            ready,
        ))
    });
    let report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    drop(runtime);
    eprintln!(
        "H2_CORE50_HANDSHAKE|traffic={traffic:?}|Core={report:?}|records={records:?}|events={:?}|loans={}",
        probe.snapshot(),
        probe.active_loans()
    );
    let (actual, queued, closed, expired, pending, _) = traffic?;
    let report = report?;
    zero(&report, 0)?;
    probe_done(&probe)?;
    assert_handshake_records(&records, &report, actual, queued, closed, expired, &pending)?;
    assert_handshake_environment(&network, &resolver_calls)?;
    no_outbound(&sentinel)?;
    require(
        control
            .native_h2_socks_memory_snapshot()
            .is_some_and(|m| m.queue_len == 0),
        "Q2 not drained",
    )?;
    drop(TcpListener::bind(address)?);
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Finish {
    Release,
    Deadline,
    CoreCancel,
}
fn driver_case(kind: Kind, finish: Finish) -> io::Result<()> {
    let fixture = Fixture::start_core_exchange("packet-up", true)?;
    let reserved = reservation()?;
    let address = reserved.local_addr()?;
    let StartedCore {
        core,
        control,
        network,
        resolver_calls,
        ..
    } = fixture::start_core(
        &fixture.core_config(address, CoreAuth::NoAuth, false),
        reserved,
        CoreBuilder::Injected,
    )?;
    let probe = control.admission50_probe(true)?;
    let loan = probe.loan_available(kind)?;
    require(
        loan.count == 2048,
        "driver test must loan original2048 free permits",
    )?;
    let target = fixture.target_address;
    let (allow_read, read_allowed) = std::sync::mpsc::sync_channel(1);
    let generator = thread::spawn(move || -> io::Result<(SocketAddr, Vec<u8>)> {
        let mut socket = client(address)?;
        let peer = socket.local_addr()?;
        let wire = exchange_driver_socket(&mut socket, address, target, finish, &read_allowed)?;
        Ok((peer, wire))
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut loan = Some(loan);
    let coordinated = runtime.block_on(coordinate_driver_wait(
        &probe,
        kind,
        finish,
        &mut loan,
        &allow_read,
        &control,
    ));
    // All branches return the original borrowed permits before parent shutdown.
    drop(loan.take());
    drop(allow_read);
    let generated = generator
        .join()
        .map_err(|_| fail("generator helper panicked"))
        .and_then(|r| r);
    let before_shutdown = probe.snapshot();
    let available_before_shutdown = probe.available(kind);
    let report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    let server = fixture.finish();
    drop(runtime);
    eprintln!(
        "H2_CORE50_DRIVER|kind={kind:?}|finish={finish:?}|coord={coordinated:?}|generator={generated:?}|events={before_shutdown:?}|available_before_shutdown={available_before_shutdown:?}|Core={report:?}|records={records:?}|server={server:?}"
    );
    let (pending, action) = coordinated?;
    let (peer, wire) = generated?;
    let report = report?;
    zero(&report, 0)?;
    probe_done(&probe)?;
    let [r] = records.as_slice() else {
        return Err(fail("one real Core report required"));
    };
    require(
        r.peer_addr == peer && r.admitted_at + IO == pending.deadline.unwrap(),
        "driver deadline/peer not bound to original Core admission",
    )?;
    let selected = before_shutdown
        .iter()
        .filter(|e| e.id == pending.id && e.kind == kind)
        .collect::<Vec<_>>();
    if finish == Finish::Release {
        assert_released_driver(&selected, r, action)?;
        server_finished(&server?)?;
    } else {
        assert_failed_driver(&report, r, &selected, &pending, &wire, finish)?;
        let s = server?;
        require(
            s.targets == 0
                && s.server.h2().accepted_requests() == 0
                && report
                    .native_h2_socks()
                    .unwrap()
                    .endpoint
                    .as_ref()
                    .is_some_and(|e| e.parent.h2_connections == 0),
            "blocked driver wait started physical/target work",
        )?;
    }
    require(
        resolver_calls.load(Ordering::Acquire) == 0
            && network.report().failures() == 0
            && control
                .native_h2_socks_memory_snapshot()
                .is_some_and(|m| m.queue_len == 0),
        "DNS/platform/Q2 cleanup failed",
    )?;
    drop(TcpListener::bind(address)?);
    Ok(())
}
#[test]
#[ignore = "six real Core cases: two original driver semaphores x release/deadline/Corewide cancellation; borrowed2048 permits explicitly accounted"]
fn native_h2_core_driver_original_permit_wait_release_deadline_and_core_cancel() -> io::Result<()> {
    for kind in [Kind::DriverAdmission, Kind::DriverSession] {
        for finish in [Finish::Release, Finish::Deadline, Finish::CoreCancel] {
            driver_case(kind, finish)?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "one real packet Core; original SessionPanic(2) with successful live A sibling; no false B session record"]
fn native_h2_core_session_panic_keeps_real_business_sibling_and_all_owners() -> io::Result<()> {
    let listener = reservation()?;
    listener.set_nonblocking(true)?;
    let target_address = listener.local_addr()?;
    let fixture = Fixture::start_external_target("packet-up", target_address)?;
    let reserved = reservation()?;
    let address = reserved.local_addr()?;
    let calls = Arc::new(AtomicUsize::new(0));
    let network = fixture::core_platform(false);
    let gates = CoreH2ReplyTestGate::for_population(1, 1);
    let prepared = prepare_panic_case(&fixture, address, &network, &calls, &gates)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let listener = {
        let _entered = runtime.enter();
        AsyncListener::from_std(listener)?
    };
    drop(reserved);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let log = Arc::new(Targets::new(1));
    let (_release, rx) = oneshot::channel();
    let deadline = Instant::now() + IO;
    let task = runtime.spawn(target(
        listener,
        TargetContext {
            id: 1,
            mode: "packet-up",
            behavior: TargetMode::Normal,
            pair_deadline: deadline,
        },
        gates.for_session(1).unwrap(),
        log.clone(),
        rx,
        Arc::new(Barrier::new(2)),
    ));
    let traffic = runtime.block_on(bounded(deadline, async {
        let (a, peer) = connect(address, target_address, 1).await?;
        gates
            .for_session(1)
            .unwrap()
            .wait_test_uplink_idle(true)
            .await?;
        let mut b = AsyncStream::connect(address).await?;
        let b_peer = b.local_addr()?;
        read_eof(&mut b).await?;
        drop(b);
        let failed = state(
            &control,
            |s| s.task_panics == 1 && s.tasks_joined == 1 && s.active == 1,
            deadline,
        )
        .await?;
        require(
            failed.reports_completed == 0
                && failed.owner_panics == 0
                && failed.owner_alive
                && failed.listener_alive,
            "panic harmed A or fabricated B report",
        )?;
        finish_normal(a, 1, "packet-up").await?;
        log.completed(1, deadline).await?;
        state(
            &control,
            |s| s.reports_completed == 1 && s.tasks_joined == 2 && s.active == 0,
            deadline,
        )
        .await?;
        Ok((peer, b_peer, failed))
    }));
    let target_result = runtime.block_on(task).map_err(fail).and_then(|r| r);
    let targets = log.snapshot();
    let core_shutdown = Instant::now();
    let report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    let server = fixture.finish();
    drop(runtime);
    eprintln!(
        "H2_CORE50_PANIC|traffic={traffic:?}|target={target_result:?}|targets={targets:?}|Core={report:?}|records={records:?}|server={server:?}"
    );
    let (peer, b_peer, _) = traffic?;
    target_result?;
    let report = report?;
    zero(&report, 1)?;
    assert_panic_sibling(
        &report,
        &records,
        &targets,
        peer,
        b_peer,
        deadline,
        core_shutdown,
    )?;
    server_check(&server?, 1, None)?;
    assert_panic_environment(&control, &calls, &network)?;
    drop(TcpListener::bind(address)?);
    drop(TcpListener::bind(target_address)?);
    Ok(())
}

#[test]
#[ignore = "direct existing Native begin API only: cancel one queued caller while other stays Pending, then explicitly cancel remaining caller"]
fn native_h2_direct_driver_wait_cancellation_keeps_independent_caller() -> io::Result<()> {
    // Explicitly direct, not a Core per-session caller API. Both waits use the
    // existing begin caller authority; neither has submitted any physical work.
    for kind in [Kind::DriverAdmission, Kind::DriverSession] {
        let fixture = Fixture::start("packet-up", false)?;
        let mut driver = Fixture::driver()?;
        let endpoint = fixture.endpoint(&driver)?;
        let probe = driver.observer().admission50_probe()?;
        let loan = probe.loan_available(kind)?;
        let a = CancellationToken::new();
        let b = CancellationToken::new();
        let destination = fixture.destination();
        let deadline = Instant::now() + IO;
        let outcome = driver.block_on(async {
            let mut first = Box::pin(endpoint.begin(&destination, deadline, &a));
            let mut second = Box::pin(endpoint.begin(&destination, deadline, &b));
            // Drive the original futures, not a synthetic semaphore substitute.
            std::future::poll_fn(|cx| {
                Poll::Ready(require(
                    first.as_mut().poll(cx).is_pending() && second.as_mut().poll(cx).is_pending(),
                    "both original begin calls must wait",
                ))
            })
            .await?;
            // DriverSession begin_owned is an original owner task; wait for its
            // real semaphore Pending rather than equating outer oneshot wait.
            let began = Instant::now();
            probe.wait_count(kind, Phase::Pending, 2, deadline).await?;
            let invoked = Instant::now();
            a.cancel();
            let first_result = first.await;
            require(
                matches!(
                    first_result,
                    Err(crate::VlessXhttpClientSessionError::Cancelled)
                ),
                "first independent caller lost cancellation",
            )?;
            std::future::poll_fn(|cx| {
                Poll::Ready(require(
                    second.as_mut().poll(cx).is_pending(),
                    "cancel A harmed independent B",
                ))
            })
            .await?;
            b.cancel();
            let second_result = second.await;
            require(
                matches!(
                    second_result,
                    Err(crate::VlessXhttpClientSessionError::Cancelled)
                ),
                "second caller cleanup lost cancellation",
            )?;
            Ok::<_, io::Error>((began, invoked))
        });
        drop(loan);
        let endpoint_report = driver.block_on(endpoint.shutdown());
        drop(endpoint);
        let driver_report = driver.shutdown();
        let server = fixture.finish();
        eprintln!(
            "H2_CORE50_DIRECT|kind={kind:?}|outcome={outcome:?}|events={:?}|endpoint={endpoint_report:?}|driver={driver_report:?}|server={server:?}",
            probe.snapshot()
        );
        outcome?;
        probe_done(&probe)?;
        let report = driver_report.map_err(fail)?;
        let server = server?;
        require(
            endpoint_report.parent.is_quiescent()
                && endpoint_report.parent.h2_connections == 0
                && endpoint_report.sessions_remaining == 0
                && endpoint_report.admissions_remaining == 0
                && report.snapshot.sessions == 0
                && report.snapshot.admissions == 0
                && report.snapshot.tasks == 0
                && server.targets == 0,
            "direct cancellation left owners or started physical work",
        )?;
    }
    Ok(())
}

fn assert_handshake_records(
    records: &[CoreNativeH2SocksSessionRecord],
    report: &CoreRunReport,
    actual: usize,
    queued: SocketAddr,
    closed: SocketAddr,
    expired: SocketAddr,
    pending: &crate::core_h2_admission50::Event,
) -> io::Result<()> {
    require(
        records.len() == actual + 2 && report.native_h2_socks().unwrap().snapshot.cancelled == 0,
        "handshake record/cancellation count changed",
    )?;
    let final_state = report.native_h2_socks().unwrap().snapshot;
    require(
        final_state.blocked == 1
            && final_state.session_errors == actual + 1
            && records
                .iter()
                .filter(|r| r.peer_addr != queued && r.peer_addr != expired)
                .all(|r| {
                    r.report.result
                        == Err(AsyncSocksSessionError::Session(
                            SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof),
                        ))
                }),
        "incomplete peers did not retain exact EOF categories",
    )?;
    require(
        records
            .iter()
            .find(|r| r.peer_addr == queued)
            .is_some_and(|r| r.report.result == Ok(AsyncH2SocksSessionTermination::Blocked)),
        "queued sibling was not preserved",
    )?;
    require(
        records
            .iter()
            .find(|r| r.peer_addr == closed)
            .is_some_and(|r| {
                r.report.result
                    == Err(AsyncSocksSessionError::Session(
                        SocksSessionError::Handshake(SocksHandshakeIoError::UnexpectedEof),
                    ))
            }),
        "peer EOF was relabelled",
    )?;
    let r = records
        .iter()
        .find(|r| r.peer_addr == expired)
        .ok_or_else(|| fail("expired handshake record missing"))?;
    require(
        r.report.result
            == Err(AsyncSocksSessionError::Session(
                SocksSessionError::Handshake(SocksHandshakeIoError::DeadlineExceeded),
            ))
            && r.report.timings.session_finished >= Duration::from_secs(3)
            && pending.deadline.is_none(),
        "original handshake deadline was refreshed/assigned to backlog",
    )?;
    Ok(())
}

async fn coordinate_driver_wait(
    probe: &Probe,
    kind: Kind,
    finish: Finish,
    loan: &mut Option<crate::core_h2_admission50::Loan>,
    allow_read: &std::sync::mpsc::SyncSender<()>,
    control: &CoreControl,
) -> io::Result<(crate::core_h2_admission50::Event, Instant)> {
    let after = probe
        .snapshot()
        .into_iter()
        .find(|e| e.phase == Phase::LoanTaken)
        .unwrap()
        .at;
    let pending = probe
        .wait(kind, Phase::Pending, after, Instant::now() + IO)
        .await?;
    require(
        pending.deadline.is_some(),
        "driver wait lost original establish deadline",
    )?;
    let action = Instant::now();
    if finish == Finish::Deadline {
        tokio::time::sleep_until(pending.deadline.unwrap().into()).await;
    }
    allow_read.send(()).map_err(fail)?;
    match finish {
        Finish::Release => drop(loan.take()),
        Finish::Deadline => (),
        Finish::CoreCancel => {
            loan.as_ref()
                .unwrap()
                .return_after_original_wait_drop(&pending)?;
            control.request_shutdown();
        }
    }
    // At the original product cutoff use the already registered fixture
    // observation budget, not a competing 15s timer started near admission.
    // Product admission/deadline and its recorded result stay unchanged.
    let observed_until = if finish == Finish::Deadline {
        pending.deadline.unwrap() + fixture::OBSERVE
    } else {
        Instant::now() + IO
    };
    state(
        control,
        |s| s.reports_completed == 1 && s.tasks_joined == 1,
        observed_until,
    )
    .await?;
    Ok::<_, io::Error>((pending, action))
}

fn assert_released_driver(
    selected: &[&crate::core_h2_admission50::Event],
    r: &CoreNativeH2SocksSessionRecord,
    action: Instant,
) -> io::Result<()> {
    require(
        selected
            .iter()
            .any(|e| e.phase == Phase::Ready && e.at >= action),
        "original wait did not wake from actual release",
    )?;
    require(
        matches!(
            r.report.result,
            Ok(AsyncH2SocksSessionTermination::PacketClosed { .. })
        ) && r.report.connect_reply == Some(SocksReplyCode::Succeeded)
            && r.report.close_error.is_none()
            && r.report.counters.uplink.committed_bytes == CORE_UPLINK.len() as u64
            && r.report.counters.downlink.committed_bytes
                == (CORE_BANNER.len() + CORE_DOWNLINK.len()) as u64
            && r.report
                .payload_progress
                .is_some_and(|p| p.submitted() == CORE_UPLINK.len() && p.uncertain() == 0)
            && r.report.exact_ack_observed == Some(true),
        "released original driver wait did not complete exact real Core business",
    )?;
    Ok(())
}

fn assert_failed_driver(
    report: &CoreRunReport,
    r: &CoreNativeH2SocksSessionRecord,
    selected: &[&crate::core_h2_admission50::Event],
    pending: &crate::core_h2_admission50::Event,
    wire: &[u8],
    finish: Finish,
) -> io::Result<()> {
    require(
        !selected.iter().any(|e| e.phase == Phase::Ready)
            && selected.iter().any(|e| e.phase == Phase::Dropped)
            && wire.is_empty()
            && r.report.connect_reply.is_none(),
        "cancel/expiry acquired a permit or emitted false CONNECT reply",
    )?;
    if finish == Finish::Deadline {
        require(
            r.report.result
                == Err(AsyncSocksSessionError::Session(
                    SocksSessionError::ReplyDeadlineExceeded {
                        code: SocksReplyCode::TtlExpired,
                        committed: 0,
                    },
                ))
                && selected
                    .iter()
                    .filter(|e| e.phase == Phase::Dropped)
                    .all(|e| e.at >= pending.deadline.unwrap()),
            "original deadline/category changed at failed reply commit",
        )?;
    } else {
        require(
            r.report.result == Ok(AsyncH2SocksSessionTermination::Cancelled)
                && report.native_h2_socks().unwrap().snapshot.cancelled == 1,
            "Corewide original caller cancellation lost",
        )?;
    }
    Ok(())
}

fn assert_panic_sibling(
    report: &CoreRunReport,
    records: &[CoreNativeH2SocksSessionRecord],
    targets: &[TargetRecord],
    peer: SocketAddr,
    b_peer: SocketAddr,
    deadline: Instant,
    core_shutdown: Instant,
) -> io::Result<()> {
    require(
        !report.is_clean()
            && !report.native_h2_socks().unwrap().clean
            && report.start_failure().is_none()
            && report.runtime_failure().is_none(),
        "panic was erased or escalated to Core owner error",
    )?;
    let final_state = report.native_h2_socks().unwrap().snapshot;
    require(
        final_state.accepted == 2
            && final_state.tasks_started == 2
            && final_state.reports_completed == 1
            && final_state.session_errors == 0
            && final_state.cancelled == 0,
        "panic/sibling final population changed",
    )?;
    let [record] = records else {
        return Err(fail("panic must not fabricate second session report"));
    };
    let trace = Traffic {
        peers: vec![peer],
        before_abort: None,
        abort_invoked: None,
        b_ended: None,
        simultaneous_release: None,
        client_shutdown: None,
        client_eof: None,
        local_deadline: deadline,
    };
    records_check(records, &trace, "packet-up", Case::Isolation)?;
    require(
        record.id == 1
            && record.peer_addr != b_peer
            && targets[0].input == [bytes(1, false), bytes(1, true)].concat()
            && targets[0].input == targets[0].output
            && targets[0].eof.is_some()
            && targets[0].finished.is_some_and(|at| at <= core_shutdown),
        "sibling target/payload/EOF identity changed",
    )?;
    Ok(())
}

fn exchange_driver_socket(
    socket: &mut std::net::TcpStream,
    address: SocketAddr,
    target: SocketAddr,
    finish: Finish,
    read_allowed: &std::sync::mpsc::Receiver<()>,
) -> io::Result<Vec<u8>> {
    socket.write_all(&[5, 1, 0])?;
    read_two(socket, [5, 0])?;
    socket.write_all(&connect_request(target, 1))?;
    // The coordinator owns the fixed observation deadline and drops its
    // sender on every error path before joining this helper. Deadline
    // cases begin this read at the product cutoff, so a fixture timeout
    // cannot race the very product expiry being observed.
    read_allowed.recv().map_err(fail)?;
    socket.set_read_timeout(Some(IO))?;
    if finish == Finish::Release {
        connect_reply(socket, address, 0)?;
        exact(socket, CORE_BANNER)?;
        socket.write_all(CORE_UPLINK)?;
        exact(socket, CORE_DOWNLINK)?;
        eof(socket)?;
        Ok(Vec::new())
    } else {
        let mut wire = Vec::new();
        socket.read_to_end(&mut wire)?;
        Ok(wire)
    }
}

fn prepare_panic_case(
    fixture: &Fixture,
    address: SocketAddr,
    network: &crate::PlatformNetwork,
    calls: &Arc<AtomicUsize>,
    gates: &Arc<CoreH2ReplyTestGate>,
) -> io::Result<crate::PreparedCorePlan> {
    let prepared = fixture::prepare_core(
        parse_core_config_json(&fixture.core_config(address, CoreAuth::NoAuth, false))
            .map_err(fail)?,
        CoreBuilder::Injected,
        network.clone(),
        Arc::clone(calls),
    )
    .map_err(fail)?
    .with_native_h2_reply_test_gate(Arc::clone(gates))
    .with_native_h2_test_fault(NativeH2CoreTestFault::SessionPanic(2));
    Ok(prepared)
}

fn assert_panic_environment(
    control: &CoreControl,
    calls: &AtomicUsize,
    network: &crate::PlatformNetwork,
) -> io::Result<()> {
    require(
        control
            .native_h2_socks_memory_snapshot()
            .is_some_and(|m| m.queue_len == 0)
            && calls.load(Ordering::Acquire) == 0
            && network.report().failures() == 0,
        "panic Q2/DNS/platform cleanup failed",
    )?;
    Ok(())
}

async fn offer_backlog(
    queued: &mut AsyncStream,
    pending: &crate::core_h2_admission50::Event,
    control: &CoreControl,
    actual: usize,
    loan_count: usize,
) -> io::Result<()> {
    queued.write_all(&[5, 1, 0]).await?;
    let full = control.native_h2_socks_snapshot().unwrap();
    require(
        pending.deadline.is_none()
            && full.accepted == actual
            && full.frontend_tasks == actual
            && full.handshakes + loan_count == 2048,
        "backlog socket gained a session/deadline or bypassed original permits",
    )?;
    Ok(())
}

async fn complete_backlog(
    queued: &mut AsyncStream,
    probe: &Probe,
    pending: &crate::core_h2_admission50::Event,
    released_at: Instant,
    deadline: Instant,
) -> io::Result<crate::core_h2_admission50::Event> {
    read_exact_bytes(queued, &[5, 0]).await?;
    let ready = probe
        .wait(Kind::FrontendHandshake, Phase::Ready, released_at, deadline)
        .await?;
    // The existing biased frontend JoinSet branch may drop/recreate its
    // accept future when A joins. Preserve that real Drop, never pretend
    // that the same acquisition future necessarily survives the select.
    let original_dropped = probe
        .snapshot()
        .iter()
        .any(|e| e.id == pending.id && e.kind == pending.kind && e.phase == Phase::Dropped);
    require(
        ready.owner == pending.owner
            && ready.at >= released_at
            && (ready.id == pending.id || original_dropped),
        "original semaphore wake/restarted accept provenance missing",
    )?;
    queued
        .write_all(&connect_request("127.0.0.2:7".parse().unwrap(), 1))
        .await?;
    let mut reply = [0; 10];
    queued.read_exact(&mut reply).await?;
    require(
        reply[..4] == [5, 2, 0, 1],
        "queued legal Blackhole route reply changed",
    )?;
    read_eof(queued).await?;
    Ok(ready)
}

async fn wait_handshake_accepted(
    control: &CoreControl,
    actual: usize,
    deadline: Instant,
) -> io::Result<()> {
    state(
        control,
        |s| s.handshakes == actual && s.accepted == actual,
        deadline,
    )
    .await?;
    Ok(())
}

async fn wait_handshake_released(
    control: &CoreControl,
    actual: usize,
    deadline: Instant,
) -> io::Result<()> {
    state(
        control,
        |s| s.active == 0 && s.reports_completed == actual + 1,
        deadline,
    )
    .await?;
    Ok(())
}

async fn wait_handshake_expired(
    control: &CoreControl,
    actual: usize,
    deadline: Instant,
) -> io::Result<()> {
    state(
        control,
        |s| s.active == 0 && s.reports_completed == actual + 2 && s.tasks_joined == actual + 2,
        deadline,
    )
    .await?;
    Ok(())
}

fn handshake_fixture_json(address: SocketAddr, sentinel: SocketAddr) -> String {
    fixture::core_config_json("packet-up", address, sentinel, CoreAuth::NoAuth, true)
}

fn assert_handshake_environment(
    network: &crate::PlatformNetwork,
    resolver_calls: &AtomicUsize,
) -> io::Result<()> {
    require(
        network.report() == PlatformNetworkReport::default()
            && resolver_calls.load(Ordering::Acquire) == 0,
        "handshake/Blackhole touched outbound",
    )?;
    Ok(())
}
