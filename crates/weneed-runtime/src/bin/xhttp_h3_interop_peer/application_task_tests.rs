// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{reap_completed_applications, record_application_result};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::oneshot;
use tokio::task::JoinSet;

struct DropProbe(Arc<AtomicUsize>);

impl Drop for DropProbe {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

type Applications = JoinSet<Result<DropProbe, &'static str>>;

fn spawn_ready(tasks: &mut Applications, dropped: &Arc<AtomicUsize>) -> oneshot::Receiver<()> {
    let (completed, completion) = oneshot::channel();
    let output = DropProbe(Arc::clone(dropped));
    tasks.spawn(async move {
        completed.send(()).unwrap();
        Ok(output)
    });
    completion
}

async fn spawn_pending(
    tasks: &mut Applications,
    dropped: &Arc<AtomicUsize>,
) -> oneshot::Sender<()> {
    let (started, start) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let output = DropProbe(Arc::clone(dropped));
    tasks.spawn(async move {
        started.send(()).unwrap();
        released.await.unwrap();
        Ok(output)
    });
    start.await.unwrap();
    release
}

// The single-thread runtime cannot resume the receiving test until the
// sending task's poll has returned. No sleeps or timing thresholds are used.
#[tokio::test(flavor = "current_thread")]
async fn original_deferred_join_retains_every_completed_output() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut tasks = Applications::new();
    for _ in 0..64 {
        spawn_ready(&mut tasks, &dropped).await.unwrap();
    }
    assert_eq!(tasks.len(), 64);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    let mut first_error = None;
    while let Some(result) = tasks.join_next().await {
        record_application_result(result, &mut first_error);
    }
    assert_eq!(dropped.load(Ordering::SeqCst), 64);
    assert!(first_error.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn incremental_join_releases_each_batch_during_the_run() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut tasks = Applications::new();
    let mut first_error = None;
    for batch in 0..16 {
        for _ in 0..32 {
            spawn_ready(&mut tasks, &dropped).await.unwrap();
        }
        assert_eq!(tasks.len(), 32);
        assert_eq!(dropped.load(Ordering::SeqCst), batch * 32);
        reap_completed_applications(&mut tasks, &mut first_error);
        assert!(tasks.is_empty());
        assert_eq!(dropped.load(Ordering::SeqCst), (batch + 1) * 32);
    }
    assert!(first_error.is_none());
}

#[tokio::test(flavor = "current_thread")]
async fn incremental_join_keeps_first_error_and_pending_sibling() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut tasks = Applications::new();
    let release = spawn_pending(&mut tasks, &dropped).await;
    let mut first_error = None;
    for error in ["first", "second"] {
        let (completed, completion) = oneshot::channel();
        tasks.spawn(async move {
            completed.send(()).unwrap();
            Err(error)
        });
        completion.await.unwrap();
        reap_completed_applications(&mut tasks, &mut first_error);
        assert_eq!(
            first_error.as_deref(),
            Some("application task failed: first")
        );
        assert_eq!(tasks.len(), 1);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);
        assert!(!release.is_closed());
    }
    release.send(()).unwrap();
    record_application_result(tasks.join_next().await.unwrap(), &mut first_error);
    assert!(tasks.is_empty());
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert_eq!(
        first_error.as_deref(),
        Some("application task failed: first")
    );
}

#[tokio::test(flavor = "current_thread")]
async fn incremental_join_observes_panic_without_cancelling_sibling() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let mut tasks = Applications::new();
    let release = spawn_pending(&mut tasks, &dropped).await;
    let (completed, completion) = oneshot::channel();
    tasks.spawn(async move {
        completed.send(()).unwrap();
        panic!("application task panic control");
    });
    completion.await.unwrap();
    let mut first_error = None;
    reap_completed_applications(&mut tasks, &mut first_error);
    let error = first_error.as_deref().unwrap();
    assert!(error.starts_with("application task join failed:"));
    assert!(error.contains("application task panic control"));
    assert_eq!(tasks.len(), 1);
    assert_eq!(dropped.load(Ordering::SeqCst), 0);
    assert!(!release.is_closed());
    let remembered = first_error.clone();
    release.send(()).unwrap();
    record_application_result(tasks.join_next().await.unwrap(), &mut first_error);
    assert!(tasks.is_empty());
    assert_eq!(dropped.load(Ordering::SeqCst), 1);
    assert_eq!(first_error, remembered);
}
