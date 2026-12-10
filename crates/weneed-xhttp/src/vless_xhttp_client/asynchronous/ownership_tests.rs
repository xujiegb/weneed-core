// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::*;

#[test]
fn native_driver_external_async_shutdown_joins_owned_workers() {
    let mut driver = VlessXhttpH1AsyncDriver::new(1).unwrap();
    let external = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let report = external.block_on(async { driver.shutdown().unwrap() });
    assert!(report.external_shutdown_helper);
    assert!(!report.snapshot.timer_helper_alive);
    assert_eq!(report.snapshot.worker_threads, 0);
    assert_eq!(report.snapshot.tasks, 0);
    assert_eq!(report.snapshot.sessions, 0);
}

#[test]
fn native_driver_managed_drain_deadline_aborts_and_joins_instead_of_detaching() {
    let mut driver = VlessXhttpH1AsyncDriver::new(1).unwrap();
    driver.inner.retire(Box::pin(std::future::pending()));
    let result = driver.shutdown_with_budget(Duration::from_millis(30));
    let snapshot = driver.snapshot();
    eprintln!("H1_NATIVE_MANAGED_DRAIN result={result:?} snapshot={snapshot:?}");
    assert!(result.is_err());
    assert_eq!(snapshot.worker_threads, 0);
    assert_eq!(snapshot.tasks, 0);
    assert_eq!(snapshot.tasks_started, snapshot.tasks_finished);
    assert_eq!(snapshot.timer_subscriptions, 0);
    assert!(!snapshot.timer_helper_alive);
    assert_eq!(snapshot.cleanup_panics, 0);
    assert!(snapshot.cleanup_failures > 0);
}

#[test]
fn native_driver_drop_inside_external_runtime_joins_without_nested_panic() {
    let driver = VlessXhttpH1AsyncDriver::new(1).unwrap();
    let timer = driver.inner.timer.clone();
    let inner = Arc::clone(&driver.inner);
    let external = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    external.block_on(async move {
        drop(driver);
    });
    assert!(!timer.snapshot().helper_alive);
    assert_eq!(inner.tasks.load(Ordering::Acquire), 0);
}

#[test]
fn native_retirement_holds_capacity_until_its_task_has_completed() {
    let mut driver = VlessXhttpH1AsyncDriver::new(1).unwrap();
    let permit = driver
        .block_on(Arc::clone(&driver.inner.slots).acquire_owned())
        .unwrap();
    let owner = SessionTasks {
        driver: Arc::clone(&driver.inner),
        permit: Mutex::new(Some(Arc::new(permit))),
    };
    let (release, waiting) = tokio::sync::oneshot::channel();
    owner.retire(Box::pin(async move {
        waiting.await.unwrap();
    }));
    drop(owner);
    assert_eq!(driver.snapshot().sessions, 1);
    assert_eq!(driver.snapshot().tasks, 1);
    release.send(()).unwrap();
    driver.block_on(driver.inner.drain());
    assert_eq!(driver.snapshot().sessions, 0);
    assert_eq!(driver.snapshot().tasks, 0);
    let report = driver.shutdown().unwrap();
    assert_eq!(
        report.snapshot.tasks_started,
        report.snapshot.tasks_finished
    );
    assert_eq!(report.snapshot.cleanup_panics, 0);
}

#[test]
fn native_runtime_identity_rejects_an_unrelated_executor() {
    let mut driver = VlessXhttpH1AsyncDriver::new(1).unwrap();
    driver.block_on(async {
        require_runtime(&driver.inner.handle).unwrap();
    });
    let external = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    external.block_on(async {
        assert_eq!(
            require_runtime(&driver.inner.handle).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    });
    driver.shutdown().unwrap();
}
