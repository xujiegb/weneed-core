// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Per-Core fault injection; no global hook or sleeping failure simulation.
//! These are separate owner qualifications, not normal traffic samples.

use super::*;
use crate::core_host_native::NativeCoreTestFault;

fn released(report: &CoreRunReport) -> io::Result<()> {
    let native = report
        .native_socks()
        .ok_or_else(|| failure("native owner report missing"))?;
    let s = native.snapshot;
    require(
        native.resource_cleanup_clean && report.cleanup_failures().is_empty(),
        "an injected primary error left cleanup failure",
    )?;
    require(
        !s.owner_alive
            && !s.listener_alive
            && s.active == 0
            && s.handshakes == 0
            && s.sockets == 0
            && s.reserved_active == 0
            && s.reserved_handshakes == 0,
        "frontend resources remain after injected fault",
    )?;
    require(
        s.tasks_started == s.tasks_finished
            && s.tasks_started == s.tasks_joined
            && s.frontend_tasks == 0
            && s.session_future_bytes == 0,
        "frontend future/task storage was not joined",
    )?;
    require(
        s.driver.worker_threads == 0
            && s.driver.tasks == 0
            && s.driver.sessions == 0
            && s.driver.admissions == 0
            && s.driver.endpoints == 0
            && s.driver.timer_subscriptions == 0
            && !s.driver.timer_helper_alive,
        "protocol/runtime owners remain after injected fault",
    )?;
    require(
        s.auth.worker_alive == 0
            && s.auth.queued == 0
            && s.auth.active == 0
            && s.auth.submitted == s.auth.finished,
        "auth owner remains after injected fault",
    )
}

#[test]
#[ignore = "bounded real Core startup panic/supervisor-failure qualification; three repeats per boundary"]
#[allow(
    clippy::too_many_lines,
    reason = "One bounded acquisition-stage matrix preserves all rollback identities"
)]
fn core_socks_partial_start_panics_and_supervisor_spawn_failure_join_every_acquired_owner()
-> io::Result<()> {
    for repeat in 0..3 {
        for phase in [
            NativeCoreTestFault::AfterDriver,
            NativeCoreTestFault::AfterAuth,
            NativeCoreTestFault::AfterEndpoint,
            NativeCoreTestFault::AfterBind,
        ] {
            let sentinel = TcpListener::bind("127.0.0.1:0")?;
            sentinel.set_nonblocking(true)?;
            let reservation = TcpListener::bind("127.0.0.1:0")?;
            let listener = reservation.local_addr()?;
            let calls = Arc::new(AtomicUsize::new(0));
            let plan = prepare(
                &config_json(
                    listener,
                    sentinel.local_addr()?,
                    Authentication::Password,
                    false,
                ),
                Some(CoreSocksExecutionMode::NativeH1Experimental),
                false,
                platform(),
                &calls,
            )?
            .with_native_test_fault(phase);
            let control = plan.control();
            drop(reservation);
            let error = plan
                .start()
                .expect_err("injected startup panic must fail the generation");
            let report = error.report();
            released(report)?;
            let native = report.native_socks().unwrap();
            require(
                !report.is_clean()
                    && native.snapshot.owner_panics == 1
                    && native.exit_error == Some(io::ErrorKind::Other),
                "primary startup panic was erased or reclassified as user cancellation",
            )?;
            require(
                native.auth.is_some() == (phase != NativeCoreTestFault::AfterDriver),
                "auth acquisition phase was not preserved",
            )?;
            require(
                native.endpoint.is_some()
                    == matches!(
                        phase,
                        NativeCoreTestFault::AfterEndpoint | NativeCoreTestFault::AfterBind
                    ),
                "endpoint acquisition phase was not preserved",
            )?;
            require(
                Arc::ptr_eq(report, &control.wait().map_err(failure)?),
                "retained start control changed report identity",
            )?;
            assert_no_outbound(&sentinel)?;
            require(
                calls.load(Ordering::Acquire) == 0,
                "startup fault entered resolver",
            )?;
            drop(TcpListener::bind(listener)?);
            eprintln!("CORE_SOCKS_START_FAULT repeat={repeat} phase={phase:?} report={report:?}");
        }

        let sentinel = TcpListener::bind("127.0.0.1:0")?;
        sentinel.set_nonblocking(true)?;
        let reservation = TcpListener::bind("127.0.0.1:0")?;
        let listener = reservation.local_addr()?;
        let calls = Arc::new(AtomicUsize::new(0));
        let plan = prepare(
            &config_json(
                listener,
                sentinel.local_addr()?,
                Authentication::Password,
                false,
            ),
            Some(CoreSocksExecutionMode::NativeH1Experimental),
            false,
            platform(),
            &calls,
        )?;
        let control = plan.control();
        drop(reservation);
        let error = plan
            .start_with_test_supervisor_failure()
            .expect_err("injected supervisor spawn must fail");
        let report = error.report();
        released(report)?;
        require(
            !report.is_clean() && report.native_socks().unwrap().clean,
            "clean native rollback and failed supervisor were conflated",
        )?;
        require(
            Arc::ptr_eq(report, &control.wait().map_err(failure)?),
            "supervisor rollback report changed",
        )?;
        assert_no_outbound(&sentinel)?;
        drop(TcpListener::bind(listener)?);
        eprintln!(
            "CORE_SOCKS_START_FAULT repeat={repeat} phase=supervisor-spawn report={report:?}"
        );
    }
    Ok(())
}

#[test]
#[ignore = "real per-session panic while an authenticated sibling is retained; three bounded repeats"]
fn core_socks_session_panic_preserves_the_existing_authenticated_sibling() -> io::Result<()> {
    for repeat in 0..3 {
        let sentinel = TcpListener::bind("127.0.0.1:0")?;
        sentinel.set_nonblocking(true)?;
        let reservation = TcpListener::bind("127.0.0.1:0")?;
        let listener = reservation.local_addr()?;
        let calls = Arc::new(AtomicUsize::new(0));
        let plan = prepare(
            &config_json(
                listener,
                sentinel.local_addr()?,
                Authentication::Password,
                true,
            ),
            Some(CoreSocksExecutionMode::NativeH1Experimental),
            false,
            platform(),
            &calls,
        )?
        .with_native_test_fault(NativeCoreTestFault::SessionPanic(2));
        drop(reservation);
        let core = plan.start().map_err(failure)?;
        let control = core.control();
        let mut sibling = client_socket(listener)?;
        authenticate_password(&mut sibling)?;
        wait_snapshot(&control, |s| s.active == 1 && s.handshakes == 1)?;
        let mut doomed = client_socket(listener)?;
        let read = doomed.read(&mut [0; 1]);
        require(
            matches!(read, Ok(0)),
            "panicking session did not close its socket without a false SOCKS reply",
        )?;
        wait_snapshot(&control, |s| {
            s.task_panics == 1 && s.active == 1 && s.handshakes == 1
        })?;
        sibling.write_all(&connect_request("127.0.0.2:7".parse().unwrap()))?;
        read_connect_reply(&mut sibling, 2)?;
        read_no_trailing(&mut sibling)?;
        let report = core.shutdown().map_err(failure)?;
        released(&report)?;
        let native = report.native_socks().unwrap();
        let s = native.snapshot;
        require(
            !report.is_clean()
                && !native.clean
                && native.exit_error.is_none()
                && s.task_panics == 1
                && s.owner_panics == 0,
            "a session panic was erased or escalated into an owner failure",
        )?;
        require(
            s.accepted == 2
                && s.tasks_started == 2
                && s.blocked == 1
                && s.reports_completed == 1
                && s.records_dropped == 0,
            "sibling outcome or panic ownership accounting changed",
        )?;
        let records = control.drain_native_socks_sessions();
        require(
            records.len() == 1
                && records[0].id == 1
                && records[0].peer_addr == sibling.local_addr()?,
            "surviving sibling report identity changed",
        )?;
        require(
            calls.load(Ordering::Acquire) == 0,
            "panic isolation entered DNS",
        )?;
        assert_no_outbound(&sentinel)?;
        drop((sibling, doomed));
        drop(TcpListener::bind(listener)?);
        eprintln!("CORE_SOCKS_SESSION_PANIC repeat={repeat} report={report:?} records={records:?}");
    }
    Ok(())
}

#[test]
#[ignore = "real H4 admission saturation, fifth socket release and bounded ownership; three repeats"]
fn core_socks_full_handshake_admission_waits_without_unbounded_task_growth() -> io::Result<()> {
    for repeat in 0..3 {
        let sentinel = TcpListener::bind("127.0.0.1:0")?;
        sentinel.set_nonblocking(true)?;
        let reservation = TcpListener::bind("127.0.0.1:0")?;
        let listener = reservation.local_addr()?;
        let calls = Arc::new(AtomicUsize::new(0));
        let plan = prepare(
            &config_json(
                listener,
                sentinel.local_addr()?,
                Authentication::NoAuth,
                false,
            ),
            Some(CoreSocksExecutionMode::NativeH1Experimental),
            false,
            platform(),
            &calls,
        )?;
        drop(reservation);
        let core = plan.start().map_err(failure)?;
        let control = core.control();
        let mut held = Vec::with_capacity(4);
        for _ in 0..4 {
            let mut socket = client_socket(listener)?;
            socket.write_all(&[5])?;
            held.push(socket);
        }
        wait_snapshot(&control, |s| {
            s.accepted == 4 && s.handshakes == 4 && s.active == 4
        })?;
        let mut fifth = client_socket(listener)?;
        fifth.write_all(&[5, 1, 0])?;
        fifth.set_read_timeout(Some(Duration::from_millis(25)))?;
        let pending = fifth.read(&mut [0; 2]).map_err(|error| error.kind());
        let saturated = control.native_socks_snapshot().unwrap();
        require(
            matches!(
                pending,
                Err(io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
            ),
            "fifth handshake bypassed saturated admission",
        )?;
        require(
            saturated.accepted == 4
                && saturated.frontend_tasks == 4
                && saturated.handshakes == 4
                && saturated.active == 4,
            "saturated listener created an extra task or handshake",
        )?;
        held.pop().unwrap().shutdown(Shutdown::Both)?;
        fifth.set_read_timeout(Some(BUDGET))?;
        read_two(&mut fifth, [5, 0])?;
        wait_snapshot(&control, |s| s.accepted == 5 && s.handshakes == 4)?;
        let report = core.shutdown().map_err(failure)?;
        released(&report)?;
        let s = report.native_socks().unwrap().snapshot;
        require(
            s.accepted == 5
                && s.handshake_permits_peak == 4
                && s.active_permits_peak <= 8
                && s.frontend_task_peak <= 8
                && s.cancelled == 4
                && s.session_errors == 1,
            "admission release/cancellation classifications did not reconcile",
        )?;
        require(
            calls.load(Ordering::Acquire) == 0,
            "saturated handshake entered DNS",
        )?;
        assert_no_outbound(&sentinel)?;
        drop((held, fifth));
        drop(TcpListener::bind(listener)?);
        eprintln!(
            "CORE_SOCKS_ADMISSION_FULL repeat={repeat} pending={pending:?} saturated={saturated:?} report={report:?}"
        );
    }
    Ok(())
}
