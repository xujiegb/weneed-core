// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Direct Native H2 lifecycle controls over the original endpoint and server owners.
use super::*;
use std::sync::mpsc;
use std::task::{Context, Poll, Waker};
use std::thread;

#[path = "vless_xhttp_h2_async_lifecycle_fixture.rs"]
mod fixture;

#[path = "core_host_h2_native_tests.rs"]
mod core_qualification;

#[path = "h2_ack_real_core_tests.rs"]
mod ack_real_core;
use fixture::{Fixture, IO, OBSERVE, fail, read_tail, require, streaming};

fn driver_clean(report: &VlessXhttpH2AsyncDriverReport) -> bool {
    let s = report.snapshot;
    s.worker_threads == 0
        && s.tasks == 0
        && s.sessions == 0
        && s.admissions == 0
        && s.tasks_started == s.tasks_finished
        && s.cleanup_panics == 0
        && s.cleanup_failures == 0
        && s.timer_subscriptions == 0
        && !s.timer_helper_alive
        && !report.shutdown_bound_exceeded
}
fn endpoint_clean(report: &VlessXhttpH2AsyncEndpointReport) -> bool {
    report.sessions_remaining == 0
        && report.admissions_remaining == 0
        && report.close_errors == 0
        && report.parent.is_quiescent()
        && report.parent.request_panics == 0
        && report.parent.parent_panics == 0
        && !report.shutdown_bound_exceeded
}

#[test]
fn native_h2_retained_pending_endpoint_shutdown_does_not_own_close() {
    let fixture = Fixture::start("stream-one", false).unwrap();
    let mut driver = Fixture::driver().unwrap();
    let endpoint = fixture.endpoint(&driver).unwrap();
    let destination = fixture.destination();
    let session = driver.block_on(streaming(&endpoint, &destination)).unwrap();
    let (mut entered, release) = endpoint.inner.lifecycle_hooks.hold_shutdown();
    let mut first = Box::pin(endpoint.shutdown());
    let began = driver.block_on(async {
        tokio::select! {
            event = &mut entered => event.map_err(fail),
            _ = &mut first => Err(fail("first shutdown completed while its owned close was gated")),
            () = tokio::time::sleep(OBSERVE) => Err(fail("owned shutdown did not reach its gate")),
        }
    });
    let retained_pending = driver.block_on(async {
        matches!(
            first.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Pending
        )
    });
    let late_admission = driver.block_on(endpoint.begin(
        &destination,
        Instant::now() + IO,
        &CancellationToken::new(),
    ));
    let _ = release.send(());
    // The first Future deliberately remains alive and is not polled while
    // this independent waiter observes the driver-owned terminal report.
    let second = driver.block_on(async { tokio::time::timeout(IO, endpoint.shutdown()).await });
    drop(first);
    drop(session);
    fixture.target_state.release_all();
    let final_endpoint = driver.block_on(endpoint.shutdown());
    drop(endpoint);
    let final_driver = driver.shutdown();
    let server = fixture.finish();
    began.unwrap();
    assert!(retained_pending);
    assert!(matches!(
        late_admission,
        Err(VlessXhttpClientSessionError::Cancelled)
    ));
    let second = second.expect("retained caller future blocked independent shutdown");
    assert_eq!(second.duration, final_endpoint.duration);
    assert!(endpoint_clean(&final_endpoint), "{final_endpoint:?}");
    assert!(driver_clean(&final_driver.unwrap()));
    let server = server.unwrap();
    assert_eq!(server.observations, 1);
    eprintln!(
        "H2_ENDPOINT_RETAINED_SHUTDOWN first_pending_retained=true independent_terminal=true late_admission_cancelled=true all_local_owners_joined=true server_targets={}",
        server.targets
    );
}

#[test]
fn native_h2_streaming_end_then_writer_drop_preserves_real_tcp_tail_and_sibling() {
    for mode in ["stream-one", "stream-up"] {
        let fixture = Fixture::start(mode, true).unwrap();
        let mut driver = Fixture::driver().unwrap();
        let endpoint = fixture.endpoint(&driver).unwrap();
        let destination = fixture.destination();
        let outcome: io::Result<()> = driver.block_on(async {
            let (mut a_read, mut a_write) = streaming(&endpoint, &destination).await?;
            let (mut b_read, mut b_write) = streaming(&endpoint, &destination).await?;
            require(
                a_write.write(b"A-request").await? == 9,
                "A upload count changed",
            )?;
            require(
                b_write.write(b"B-request").await? == 9,
                "B upload count changed",
            )?;
            a_write.close_write().await?;
            drop(a_write);
            require(
                !a_read.session.cancellation.is_cancelled(),
                "normal END writer Drop cancelled A reader",
            )?;
            require(
                fixture.target_state.wait_eof(b'A').await? == b"A-request",
                "A target did not observe exact TCP EOF",
            )?;
            b_write.close_write().await?;
            drop(b_write);
            require(
                fixture.target_state.wait_eof(b'B').await? == b"B-request",
                "B target did not observe exact TCP EOF",
            )?;
            fixture.target_state.gates[1].release();
            require(
                read_tail(&mut b_read).await? == b"tail-B-after-TCP-EOF",
                "sibling tail changed",
            )?;
            drop(b_read);
            require(
                !a_read.session.cancellation.is_cancelled(),
                "sibling cleanup cancelled A reader",
            )?;
            let physical = endpoint.parent_snapshot();
            require(
                physical.reality_authenticated_connections == 1 && physical.h2_connections == 1,
                "sessions did not share one actual authenticated H2 parent",
            )?;
            fixture.target_state.gates[0].release();
            require(
                read_tail(&mut a_read).await? == b"tail-A-after-TCP-EOF",
                "A tail changed after writer Drop",
            )?;
            drop(a_read);
            Ok(())
        });
        fixture.target_state.release_all();
        let local = driver.block_on(endpoint.shutdown());
        drop(endpoint);
        let runtime = driver.shutdown();
        let server = fixture.finish();
        outcome.unwrap();
        assert!(endpoint_clean(&local), "{mode}: {local:?}");
        assert!(driver_clean(&runtime.unwrap()));
        let server = server.unwrap();
        assert_eq!(server.targets, 2);
        assert_eq!(server.observations, 1);
        let applications = server.server.endpoint().expect("original endpoint report");
        assert_eq!(applications.applications_received(), 2);
        assert_eq!(applications.applications_end_of_stream(), 2);
        assert_eq!(applications.application_failures(), 0);
        assert_eq!(
            server
                .server
                .server()
                .expect("physical report")
                .accepted_connections(),
            1
        );
        assert_eq!(server.server.h2().request_panics(), 0);
        eprintln!(
            "H2_NORMAL_END_WRITER_DROP mode={mode} actual_target_tcp_eofs=2 exact_tails=2 actual_parent=1 sibling_preserved=true all_request_connection_driver_joins=true"
        );
    }
}

#[test]
fn native_h2_last_endpoint_drop_registration_precedes_driver_drain() {
    let fixture = Fixture::start("stream-one", false).unwrap();
    let mut driver = Fixture::driver().unwrap();
    let endpoint = fixture.endpoint(&driver).unwrap();
    let session = driver
        .block_on(streaming(&endpoint, &fixture.destination()))
        .unwrap();
    // The real begin task must have released its temporary endpoint Arc before
    // moving the one remaining public endpoint owner to the drop thread.
    driver.block_on(driver.inner.drain());
    assert_eq!(Arc::strong_count(&endpoint.inner), 1);
    let physical = endpoint.inner.physical.clone();
    assert_eq!(physical.snapshot().h2_connections, 1);
    assert_eq!(physical.snapshot().reality_authenticated_connections, 1);
    let registration = Arc::clone(&endpoint.inner.drop_submitted);
    let (entered, release) = endpoint.inner.lifecycle_hooks.hold_drop();
    let (waiting, waited) = mpsc::channel();
    *registration.wait_observer.lock().unwrap() = Some(waiting);
    let dropped = thread::spawn(move || drop(endpoint));
    let entered = entered.recv_timeout(OBSERVE);
    let returned = Arc::new(AtomicBool::new(false));
    let observed_returned = Arc::clone(&returned);
    let release_owner = Arc::clone(&release);
    let released = thread::spawn(move || {
        let observed_wait = waited.recv_timeout(OBSERVE).is_ok();
        let returned_early = observed_returned.load(Ordering::Acquire);
        release_owner.release();
        (observed_wait, returned_early)
    });
    let runtime = driver.shutdown();
    returned.store(true, Ordering::Release);
    let drop_joined = dropped.join();
    let release_result = released.join();
    drop(session);
    let physical = physical.snapshot();
    let server = fixture.finish();
    entered.unwrap();
    drop_joined.unwrap();
    let (observed_wait, returned_early) = release_result.unwrap();
    assert!(observed_wait && !returned_early && !release.expired.load(Ordering::Acquire));
    assert!(registration.finished.load(Ordering::Acquire));
    assert!(driver_clean(&runtime.unwrap()));
    assert!(physical.is_quiescent(), "{physical:?}");
    server.unwrap();
    eprintln!(
        "H2_LAST_ENDPOINT_DROP weak_upgrade_failed=true driver_observed_drop_registration=true no_early_driver_terminal=true destructor_submitted_before_drain=true original_parent_receipts_joined=true"
    );
}

#[path = "h2_real_control_tests.rs"]
mod real_parent_controls;

#[path = "h2_protocol80_tests.rs"]
mod protocol80;

#[path = "native_h2_stream_admission86_tests.rs"]
mod stream_admission86;

#[path = "h2_packet_submission_direct_tests.rs"]
mod packet_submission_direct;
