// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Barrier, mpsc};
use std::task::{Wake, Waker};

use weneed_reality_server_flight::CancellationToken;

use super::*;

#[cfg(feature = "experimental-h2-async")]
#[test]
fn h2_timer_observation_getters_preserve_original_registration_identity() {
    let mut timer = AckCheckTimer::new(1).unwrap();
    let before = Instant::now();
    let registration = timer.handle().register_next_check().unwrap();
    let after = Instant::now();
    let registered = registration.registered_at();
    let planned = registration.planned_deadline();
    let id = registration.registration_id();
    assert!(before <= registered && registered <= after);
    assert_eq!(planned.duration_since(registered), ACK_CHECK_INTERVAL);
    assert_eq!(registration.key, (planned, id));
    assert!(id > 0);
    drop(registration);
    timer.shutdown().unwrap();
    let snapshot = timer.snapshot();
    assert_eq!(
        (snapshot.registered, snapshot.cancelled, snapshot.active),
        (1, 1, 0)
    );
    assert!(!snapshot.helper_alive);
}

const PHASES_MS: [u64; 4] = [0, 5, 10, 18];
const REPEATS: usize = 3;
const NORMAL_CYCLES: usize = 150;
const CONCURRENCIES: [usize; 3] = [1, 100, 1000];
const RUN_LIMIT: Duration = Duration::from_secs(30);
const DRAIN_LIMIT: Duration = Duration::from_secs(5);

fn current_thread_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn gated_timer(
    capacity: usize,
    point: GatePoint,
) -> (AckCheckTimer, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let inner = Inner::new(capacity);
    *inner.gate.lock().unwrap() = Some(TestGate {
        point,
        entered: entered_tx,
        release: release_rx,
    });
    (AckCheckTimer::start(inner).unwrap(), entered_rx, release_tx)
}

fn assert_conserved(snapshot: AckCheckTimerSnapshot) {
    assert_eq!(
        snapshot.registered,
        u64::try_from(snapshot.active).unwrap() + snapshot.completed + snapshot.cancelled
    );
    assert!(snapshot.active <= snapshot.capacity);
    assert!(snapshot.queued <= snapshot.active);
    assert!(snapshot.peak <= snapshot.capacity);
}

#[test]
fn zero_capacity_is_rejected() {
    let result = AckCheckTimer::new(0);
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidInput));
}

#[test]
fn selected_deadline_survives_only_entry_cancel_and_new_registration() {
    for _ in 0..REPEATS {
        let (mut timer, entered, release) = gated_timer(1, GatePoint::BeforeSleep);
        let handle = timer.handle();
        let first = handle.register_next_check().unwrap();
        let first_deadline = first.planned_deadline();
        entered.recv_timeout(DRAIN_LIMIT).unwrap();
        drop(first);
        assert_eq!(handle.snapshot().active, 0);
        let next = handle.register_next_check().unwrap();
        let next_deadline = next.planned_deadline();
        assert!(next_deadline >= first_deadline);
        assert_eq!(handle.snapshot().registered, 2);
        release.send(()).unwrap();
        let tick = current_thread_runtime().block_on(async {
            tokio::time::timeout(DRAIN_LIMIT, next)
                .await
                .unwrap()
                .unwrap()
        });
        assert_eq!(tick.registration_id, 2);
        assert_eq!(tick.planned_deadline, next_deadline);
        assert!(tick.observed_at >= next_deadline);
        assert!(tick.notified_at >= tick.observed_at);
        timer.shutdown().unwrap();
        let snapshot = timer.snapshot();
        assert_eq!(snapshot.completed, 1);
        assert_eq!(snapshot.cancelled, 1);
        assert_eq!(snapshot.active, 0);
        assert!(!snapshot.helper_alive);
        assert_conserved(snapshot);
    }
}

#[test]
fn due_batch_still_holds_capacity_and_cancel_drops_its_receiver() {
    for _ in 0..REPEATS {
        let (mut timer, entered, release) = gated_timer(1, GatePoint::BeforeNotify);
        let handle = timer.handle();
        let registration = handle.register_next_check().unwrap();
        entered.recv_timeout(DRAIN_LIMIT).unwrap();
        let snapshot = handle.snapshot();
        assert_eq!(snapshot.queued, 0);
        assert_eq!(snapshot.active, 1);
        assert!(matches!(
            handle.register_next_check(),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        ));
        drop(registration);
        assert_eq!(handle.snapshot().active, 0);
        let next = handle.register_next_check().unwrap();
        drop(next);
        release.send(()).unwrap();
        timer.shutdown().unwrap();
        let snapshot = timer.snapshot();
        assert_eq!(snapshot.cancelled, 2);
        assert_eq!(snapshot.fired, 0);
        assert_conserved(snapshot);
    }
}

#[test]
fn idle_registration_wake_and_shutdown_close_every_waiter() {
    for _ in 0..REPEATS {
        let (observer, events) = mpsc::channel();
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let mut inner = Inner::new(2);
        inner.observer = Some(observer);
        *inner.gate.lock().unwrap() = Some(TestGate {
            point: GatePoint::BeforeSleep,
            entered: entered_tx,
            release: release_rx,
        });
        let mut timer = AckCheckTimer::start(inner).unwrap();
        assert!(matches!(
            events.recv_timeout(DRAIN_LIMIT).unwrap(),
            WorkerEvent::Idle
        ));
        let handle = timer.handle();
        let first = handle.register_next_check().unwrap();
        let second = handle.register_next_check().unwrap();
        loop {
            if let WorkerEvent::SleepSelected(deadline) =
                events.recv_timeout(DRAIN_LIMIT).unwrap()
            {
                assert!(deadline <= second.planned_deadline());
                break;
            }
        }
        entered_rx.recv_timeout(DRAIN_LIMIT).unwrap();
        timer.inner.stop();
        release_tx.send(()).unwrap();
        timer.shutdown().unwrap();
        let runtime = current_thread_runtime();
        for registration in [first, second] {
            assert!(runtime.block_on(registration).is_err());
        }
        assert!(matches!(
            handle.register_next_check(),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe
        ));
        let snapshot = handle.snapshot();
        assert_eq!(snapshot.active, 0);
        assert_eq!(snapshot.queued, 0);
        assert!(!snapshot.accepting);
        assert!(!snapshot.helper_alive);
        assert_conserved(snapshot);
    }
}

#[test]
fn shutdown_and_registration_have_one_serial_admission_boundary() {
    for _ in 0..REPEATS {
        let mut timer = AckCheckTimer::new(1).unwrap();
        let handle = timer.handle();
        let start = Arc::new(Barrier::new(2));
        let register_start = Arc::clone(&start);
        let register = thread::spawn(move || {
            register_start.wait();
            handle.register_next_check()
        });
        start.wait();
        timer.shutdown().unwrap();
        match register.join().unwrap() {
            Ok(registration) => {
                assert!(current_thread_runtime().block_on(registration).is_err());
            }
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::BrokenPipe),
        }
        let snapshot = timer.snapshot();
        assert_eq!(snapshot.active, 0);
        assert_eq!(snapshot.queued, 0);
        assert!(!snapshot.helper_alive);
        assert_conserved(snapshot);
    }
}

#[derive(Default)]
struct WakeCount(AtomicUsize);

impl Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

async fn wait_or_cancel(
    registration: AckCheckRegistration,
    token: &CancellationToken,
) -> io::Result<bool> {
    tokio::select! {
        biased;
        () = token.cancelled() => Ok(false),
        tick = registration => tick.map(|_| true),
    }
}

#[test]
fn real_token_precancel_and_registered_future_cancel_release_permits() {
    for precancel in [true, false] {
        for _ in 0..REPEATS {
            let (mut timer, entered, release) = gated_timer(1, GatePoint::BeforeSleep);
            let handle = timer.handle();
            let registration = handle.register_next_check().unwrap();
            entered.recv_timeout(DRAIN_LIMIT).unwrap();
            let token = CancellationToken::new();
            if precancel {
                token.cancel();
            }
            let counter = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&counter));
            let mut context = Context::from_waker(&waker);
            let mut waiting = Box::pin(wait_or_cancel(registration, &token));
            if !precancel {
                assert!(waiting.as_mut().poll(&mut context).is_pending());
                token.cancel();
                assert!(counter.0.load(Ordering::SeqCst) > 0);
            }
            assert!(matches!(
                waiting.as_mut().poll(&mut context),
                Poll::Ready(Ok(false))
            ));
            drop(waiting);
            let snapshot = handle.snapshot();
            assert_eq!(snapshot.active, 0);
            assert_eq!(snapshot.cancelled, 1);
            assert_eq!(snapshot.fired, 0);
            release.send(()).unwrap();
            timer.shutdown().unwrap();
            assert_conserved(timer.snapshot());
        }
    }
}

#[test]
fn progress_notifications_do_not_reset_the_pending_periodic_deadline() {
    for _ in 0..REPEATS {
        let mut timer = AckCheckTimer::new(1).unwrap();
        let handle = timer.handle();
        let registration = handle.register_next_check().unwrap();
        let deadline = registration.planned_deadline();
        let tick = current_thread_runtime().block_on(async {
            tokio::pin!(registration);
            for _ in 0..8 {
                tokio::select! {
                    biased;
                    () = std::future::ready(()) => {},
                    _ = &mut registration => panic!("progress branch must be selected first"),
                }
                assert_eq!(registration.planned_deadline(), deadline);
            }
            registration.await.unwrap()
        });
        assert_eq!(tick.planned_deadline, deadline);
        assert_eq!(handle.snapshot().registered, 1);
        timer.shutdown().unwrap();
        assert_conserved(timer.snapshot());
    }
}

#[test]
fn worker_failure_closes_waiters_and_is_reported_by_the_owner() {
    let (mut timer, entered, release) = gated_timer(1, GatePoint::BeforeSleep);
    let registration = timer.handle().register_next_check().unwrap();
    entered.recv_timeout(DRAIN_LIMIT).unwrap();
    // The test-only gate injects a worker panic outside the registry lock.
    drop(release);
    assert!(current_thread_runtime().block_on(registration).is_err());
    assert!(timer.shutdown().is_err());
    let snapshot = timer.snapshot();
    assert_eq!(snapshot.active, 0);
    assert!(!snapshot.helper_alive);
    assert_conserved(snapshot);
}

#[derive(Clone, Copy)]
struct CheckSample {
    session: usize,
    cycle: usize,
    started: Instant,
    planned: Instant,
    observed: Option<Instant>,
    notified: Option<Instant>,
    checked: Instant,
}

struct NormalRun {
    mode: &'static str,
    origin: Instant,
    samples: Vec<CheckSample>,
    timer: Option<AckCheckTimerSnapshot>,
    join_elapsed: Option<Duration>,
}

#[derive(Default)]
struct StartGate {
    start: Mutex<Option<Instant>>,
    changed: Condvar,
}

impl StartGate {
    fn open(&self) -> Instant {
        let start = Instant::now();
        *self.start.lock().unwrap() = Some(start);
        self.changed.notify_all();
        start
    }

    fn wait(&self) -> Instant {
        let mut start = self.start.lock().unwrap();
        while start.is_none() {
            start = self.changed.wait(start).unwrap();
        }
        start.unwrap()
    }
}

// Same wait loop as the retained SystemDownlinkClock, including its real
// token flag checks and twenty-millisecond maximum individual sleep.
fn old_wait(deadline: Instant, cancellation: &CancellationToken) -> bool {
    loop {
        if cancellation.is_cancelled() {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep((deadline - now).min(ACK_CHECK_INTERVAL));
    }
}

fn baseline_session(
    session: usize,
    start: &StartGate,
    stop: &CancellationToken,
) -> io::Result<Vec<CheckSample>> {
    let limit = start.wait() + RUN_LIMIT;
    let mut samples = Vec::with_capacity(NORMAL_CYCLES);
    for cycle in 0..NORMAL_CYCLES {
        let started = Instant::now();
        if started >= limit {
            stop.cancel();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "baseline run limit",
            ));
        }
        let planned = started + ACK_CHECK_INTERVAL;
        if !old_wait(planned, stop) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "baseline stopped",
            ));
        }
        samples.push(CheckSample {
            session,
            cycle,
            started,
            planned,
            observed: None,
            notified: None,
            checked: Instant::now(),
        });
    }
    Ok(samples)
}

fn run_baseline(concurrency: usize) -> io::Result<NormalRun> {
    let start = Arc::new(StartGate::default());
    let stop = CancellationToken::new();
    let mut workers = Vec::with_capacity(concurrency);
    let mut failure = None;
    for session in 0..concurrency {
        let session_start = Arc::clone(&start);
        let session_stop = stop.clone();
        match thread::Builder::new()
            .name(format!("ack-timer-old-{session}"))
            .stack_size(512 * 1024)
            .spawn(move || baseline_session(session, &session_start, &session_stop))
        {
            Ok(worker) => workers.push(worker),
            Err(error) => {
                stop.cancel();
                failure = Some(error);
                break;
            }
        }
    }
    let origin = start.open();
    let mut samples = Vec::with_capacity(concurrency * NORMAL_CYCLES);
    for worker in workers {
        match worker.join() {
            Ok(Ok(session_samples)) => samples.extend(session_samples),
            Ok(Err(error)) => {
                failure.get_or_insert(error);
                stop.cancel();
            }
            Err(_) => {
                failure.get_or_insert_with(|| io::Error::other("baseline worker panicked"));
                stop.cancel();
            }
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    Ok(NormalRun {
        mode: "baseline",
        origin,
        samples,
        timer: None,
        join_elapsed: None,
    })
}

async fn candidate_session(
    session: usize,
    handle: AckCheckTimerHandle,
    start: Arc<tokio::sync::Barrier>,
) -> io::Result<Vec<CheckSample>> {
    start.wait().await;
    let mut samples = Vec::with_capacity(NORMAL_CYCLES);
    for cycle in 0..NORMAL_CYCLES {
        let started = Instant::now();
        let registration = handle.register_next_check()?;
        let planned = registration.planned_deadline();
        let tick = registration.await?;
        samples.push(CheckSample {
            session,
            cycle,
            started,
            planned,
            observed: Some(tick.observed_at),
            notified: Some(tick.notified_at),
            checked: Instant::now(),
        });
    }
    Ok(samples)
}

async fn collect_samples(
    tasks: &mut tokio::task::JoinSet<io::Result<Vec<CheckSample>>>,
    capacity: usize,
) -> io::Result<Vec<CheckSample>> {
    let mut samples = Vec::with_capacity(capacity);
    while let Some(result) = tasks.join_next().await {
        samples.extend(result.map_err(io::Error::other)??);
    }
    Ok(samples)
}

async fn abort_and_drain<T: 'static>(tasks: &mut tokio::task::JoinSet<T>) -> io::Result<()> {
    tasks.abort_all();
    tokio::time::timeout(DRAIN_LIMIT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "qualification task drain"))
}

async fn candidate_samples(
    concurrency: usize,
    handle: &AckCheckTimerHandle,
) -> io::Result<Vec<CheckSample>> {
    let start = Arc::new(tokio::sync::Barrier::new(concurrency + 1));
    let mut tasks = tokio::task::JoinSet::new();
    for session in 0..concurrency {
        tasks.spawn(candidate_session(
            session,
            handle.clone(),
            Arc::clone(&start),
        ));
    }
    let outcome = tokio::time::timeout(RUN_LIMIT, async {
        start.wait().await;
        collect_samples(&mut tasks, concurrency * NORMAL_CYCLES).await
    })
    .await;
    match outcome {
        Ok(Ok(samples)) => Ok(samples),
        failed => {
            abort_and_drain(&mut tasks).await?;
            match failed {
                Ok(Err(error)) => Err(error),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "candidate run limit",
                )),
                Ok(Ok(_)) => unreachable!(),
            }
        }
    }
}

fn run_candidate(concurrency: usize) -> io::Result<NormalRun> {
    let mut timer = AckCheckTimer::new(concurrency)?;
    let handle = timer.handle();
    let origin = Instant::now();
    let outcome = current_thread_runtime().block_on(candidate_samples(concurrency, &handle));
    let join_elapsed = timer.shutdown()?;
    let snapshot = timer.snapshot();
    assert_conserved(snapshot);
    assert_eq!(snapshot.active, 0);
    assert!(!snapshot.helper_alive);
    Ok(NormalRun {
        mode: "candidate",
        origin,
        samples: outcome?,
        timer: Some(snapshot),
        join_elapsed: Some(join_elapsed),
    })
}

fn evidence_root() -> PathBuf {
    let root = PathBuf::from(
        std::env::var_os("WENEED_H1_TIMER_QUALIFICATION_DIR")
            .expect("set WENEED_H1_TIMER_QUALIFICATION_DIR to a fresh evidence directory"),
    );
    assert!(root.is_dir(), "evidence directory must already exist");
    root
}

fn create_evidence(path: &Path) -> io::Result<BufWriter<File>> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map(BufWriter::new)
}

fn optional_time(at: Option<Instant>, origin: Instant) -> String {
    at.map_or_else(
        || "NA".to_owned(),
        |at| at.saturating_duration_since(origin).as_nanos().to_string(),
    )
}

fn write_normal_run(
    root: &Path,
    concurrency: usize,
    repeat: usize,
    run: &NormalRun,
) -> io::Result<()> {
    let name = format!("normal-c{concurrency}-r{repeat}-{}", run.mode);
    let mut file = create_evidence(&root.join(format!("{name}.csv")))?;
    writeln!(
        file,
        "session,cycle,start_ns,planned_ns,observed_ns,notified_ns,check_ns,wait_ns,lateness_ns"
    )?;
    for sample in &run.samples {
        writeln!(
            file,
            "{},{},{},{},{},{},{},{},{}",
            sample.session,
            sample.cycle,
            sample.started.duration_since(run.origin).as_nanos(),
            sample.planned.duration_since(run.origin).as_nanos(),
            optional_time(sample.observed, run.origin),
            optional_time(sample.notified, run.origin),
            sample.checked.duration_since(run.origin).as_nanos(),
            sample.checked.duration_since(sample.started).as_nanos(),
            sample
                .checked
                .saturating_duration_since(sample.planned)
                .as_nanos(),
        )?;
    }
    file.flush()?;
    let mut metadata = create_evidence(&root.join(format!("{name}.txt")))?;
    writeln!(
        metadata,
        "mode={} concurrency={concurrency} repeat={repeat}",
        run.mode
    )?;
    writeln!(
        metadata,
        "cycles_per_session={NORMAL_CYCLES} samples={}",
        run.samples.len()
    )?;
    writeln!(
        metadata,
        "timer={:?} join_elapsed={:?}",
        run.timer, run.join_elapsed
    )?;
    writeln!(
        metadata,
        "sample_size={} capacity={}",
        std::mem::size_of::<CheckSample>(),
        run.samples.capacity()
    )?;
    metadata.flush()
}

#[derive(Clone, Copy, Debug)]
struct NormalSummary {
    wait_median: Duration,
    lateness_p95: Duration,
    lateness_p99: Duration,
    max_lateness: Duration,
}

// Frozen empirical quantile: sorted index floor((n - 1) * percentage / 100).
fn quantile(sorted: &[Duration], percentage: usize) -> Duration {
    sorted[(sorted.len() - 1) * percentage / 100]
}

fn summarize_normal(run: &NormalRun) -> NormalSummary {
    let mut waits = Vec::with_capacity(run.samples.len());
    let mut lateness = Vec::with_capacity(run.samples.len());
    for sample in &run.samples {
        waits.push(sample.checked.duration_since(sample.started));
        lateness.push(sample.checked.saturating_duration_since(sample.planned));
    }
    waits.sort_unstable();
    lateness.sort_unstable();
    NormalSummary {
        wait_median: quantile(&waits, 50),
        lateness_p95: quantile(&lateness, 95),
        lateness_p99: quantile(&lateness, 99),
        max_lateness: *lateness.last().unwrap(),
    }
}

fn write_session_distribution(
    root: &Path,
    concurrency: usize,
    repeat: usize,
    run: &NormalRun,
) -> io::Result<()> {
    let mut sessions = vec![Vec::with_capacity(NORMAL_CYCLES); concurrency];
    for sample in &run.samples {
        if sample.checked < sample.planned {
            return Err(io::Error::other(
                "ACK check happened before its planned deadline",
            ));
        }
        sessions[sample.session].push(sample.checked.duration_since(sample.started));
    }
    let name = format!("normal-c{concurrency}-r{repeat}-{}-sessions.csv", run.mode);
    let mut file = create_evidence(&root.join(name))?;
    writeln!(
        file,
        "session,cycles,wait_median_ns,wait_p95_ns,max_wait_ns"
    )?;
    for (session, waits) in sessions.iter_mut().enumerate() {
        if waits.len() != NORMAL_CYCLES {
            return Err(io::Error::other(
                "session did not complete every registered cycle",
            ));
        }
        waits.sort_unstable();
        writeln!(
            file,
            "{session},{},{},{},{}",
            waits.len(),
            quantile(waits, 50).as_nanos(),
            quantile(waits, 95).as_nanos(),
            waits.last().unwrap().as_nanos()
        )?;
    }
    file.flush()
}

fn qualification_violations(
    concurrency: usize,
    baseline: NormalSummary,
    candidate: NormalSummary,
) -> Vec<&'static str> {
    let mut failures = Vec::new();
    if candidate.wait_median > baseline.wait_median + Duration::from_millis(1) {
        failures.push("candidate median wait exceeds control + 1ms");
    }
    if candidate.lateness_p95 > baseline.lateness_p95 + Duration::from_millis(2) {
        failures.push("candidate p95 deadline lateness exceeds control + 2ms");
    }
    if concurrency == 1 && candidate.wait_median > Duration::from_millis(22) {
        failures.push("C1 candidate median exceeds 22ms; coarse 25-31ms cadence is rejected");
    }
    if candidate.wait_median >= baseline.wait_median + Duration::from_millis(5) {
        failures.push("candidate has a stable extra timer step of at least 5ms");
    }
    failures
}

fn normal_pair(root: &Path, concurrency: usize, repeat: usize) -> io::Result<Vec<String>> {
    let candidate_first = repeat % 2 == 1;
    eprintln!(
        "H1_ACK_TIMER_NORMAL_BEGIN c={concurrency} repeat={repeat} candidate_first={candidate_first}"
    );
    let (baseline, candidate) = if candidate_first {
        let candidate = run_candidate(concurrency)?;
        write_normal_run(root, concurrency, repeat, &candidate)?;
        let baseline = run_baseline(concurrency)?;
        (baseline, candidate)
    } else {
        let baseline = run_baseline(concurrency)?;
        write_normal_run(root, concurrency, repeat, &baseline)?;
        let candidate = run_candidate(concurrency)?;
        (baseline, candidate)
    };
    let second = if candidate_first {
        &baseline
    } else {
        &candidate
    };
    write_normal_run(root, concurrency, repeat, second)?;
    write_session_distribution(root, concurrency, repeat, &baseline)?;
    write_session_distribution(root, concurrency, repeat, &candidate)?;
    let baseline_summary = summarize_normal(&baseline);
    let candidate_summary = summarize_normal(&candidate);
    let violations = qualification_violations(concurrency, baseline_summary, candidate_summary);
    eprintln!(
        "H1_ACK_TIMER_NORMAL c={concurrency} repeat={repeat} candidate_first={candidate_first} baseline={baseline_summary:?} candidate={candidate_summary:?} violations={violations:?}"
    );
    // Explicit reads keep the descriptive tail fields part of the report
    // without treating these finite observations as tail-probability proof.
    let mut result =
        create_evidence(&root.join(format!("normal-c{concurrency}-r{repeat}-comparison.txt")))?;
    writeln!(
        result,
        "baseline={baseline_summary:?}\ncandidate={candidate_summary:?}\nviolations={violations:?}"
    )?;
    writeln!(
        result,
        "control_p99={:?} candidate_p99={:?} control_max={:?} candidate_max={:?}",
        baseline_summary.lateness_p99,
        candidate_summary.lateness_p99,
        baseline_summary.max_lateness,
        candidate_summary.max_lateness
    )?;
    result.flush()?;
    Ok(violations
        .into_iter()
        .map(|message| format!("c={concurrency} repeat={repeat}: {message}"))
        .collect())
}

#[test]
#[ignore = "real Windows qualification: archive source/EXE and set a fresh WENEED_H1_TIMER_QUALIFICATION_DIR"]
fn qualified_shared_ack_timer_normal_cadence() {
    let root = evidence_root();
    let mut failures = Vec::new();
    for concurrency in CONCURRENCIES {
        for repeat in 0..REPEATS {
            failures.extend(normal_pair(&root, concurrency, repeat).unwrap());
        }
    }
    assert!(
        failures.is_empty(),
        "normal cadence qualification failed: {failures:?}"
    );
}

struct PhaseControl {
    registered: mpsc::Sender<()>,
    worker: JoinHandle<io::Result<Instant>>,
}

fn phase_control(token: CancellationToken, phase_ms: u64) -> io::Result<PhaseControl> {
    let (registered, ready) = mpsc::channel();
    let worker = thread::Builder::new()
        .name("ack-timer-test-canceller".to_owned())
        .stack_size(HELPER_STACK_BYTES)
        .spawn(move || {
            ready.recv_timeout(DRAIN_LIMIT).map_err(io::Error::other)?;
            if phase_ms > 0 {
                thread::sleep(Duration::from_millis(phase_ms));
            }
            let cancelled_at = Instant::now();
            token.cancel();
            Ok(cancelled_at)
        })?;
    Ok(PhaseControl { registered, worker })
}

struct CancelSample {
    mode: &'static str,
    started: Instant,
    planned: Instant,
    cancelled: Instant,
    subscription_removed: Instant,
    task_finished: Instant,
    deadline_won: bool,
    join_elapsed: Option<Duration>,
    timer: Option<AckCheckTimerSnapshot>,
}

struct CancelTaskCompletion {
    started: Instant,
    planned: Instant,
    subscription_removed: Instant,
    task_finished: Instant,
    deadline_won: bool,
}

fn baseline_cancel(phase_ms: u64) -> io::Result<CancelSample> {
    let token = CancellationToken::new();
    let PhaseControl { registered, worker } = phase_control(token.clone(), phase_ms)?;
    let started = Instant::now();
    let planned = started + ACK_CHECK_INTERVAL;
    let announced = registered.send(()).map_err(io::Error::other);
    let deadline_won = announced.is_ok() && old_wait(planned, &token);
    let task_finished = Instant::now();
    let cancelled = worker
        .join()
        .map_err(|_| io::Error::other("canceller panicked"));
    announced?;
    let cancelled = cancelled??;
    Ok(CancelSample {
        mode: "baseline",
        started,
        planned,
        cancelled,
        subscription_removed: task_finished,
        task_finished,
        deadline_won,
        join_elapsed: None,
        timer: None,
    })
}

async fn cancelled_task(
    handle: AckCheckTimerHandle,
    token: CancellationToken,
    registered: mpsc::Sender<()>,
) -> io::Result<CancelTaskCompletion> {
    let started = Instant::now();
    let registration = handle.register_next_check()?;
    let planned = registration.planned_deadline();
    registered.send(()).map_err(io::Error::other)?;
    let deadline_won = wait_or_cancel(registration, &token).await?;
    let subscription_removed = Instant::now();
    if deadline_won {
        // Retain this missed phase as a missed phase. Awaiting its eventual
        // cancellation only ensures the test has no detached phase owner.
        token.cancelled().await;
    }
    Ok(CancelTaskCompletion {
        started,
        planned,
        subscription_removed,
        task_finished: Instant::now(),
        deadline_won,
    })
}

fn candidate_cancel(phase_ms: u64) -> io::Result<CancelSample> {
    let mut timer = AckCheckTimer::new(1)?;
    let token = CancellationToken::new();
    let PhaseControl { registered, worker } = phase_control(token.clone(), phase_ms)?;
    let handle = timer.handle();
    let outcome = current_thread_runtime().block_on(async {
        let mut task = tokio::spawn(cancelled_task(handle, token, registered));
        if let Ok(result) = tokio::time::timeout(DRAIN_LIMIT, &mut task).await {
            result.map_err(io::Error::other)?
        } else {
            task.abort();
            let _ = task.await;
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "cancellation task drain",
            ))
        }
    });
    let shutdown = timer.shutdown();
    let cancelled = worker
        .join()
        .map_err(|_| io::Error::other("canceller panicked"));
    let join_elapsed = shutdown?;
    let cancelled = cancelled??;
    let completed = outcome?;
    let snapshot = timer.snapshot();
    assert_eq!(snapshot.active, 0);
    assert!(!snapshot.helper_alive);
    assert_conserved(snapshot);
    Ok(CancelSample {
        mode: "candidate",
        started: completed.started,
        planned: completed.planned,
        cancelled,
        subscription_removed: completed.subscription_removed,
        task_finished: completed.task_finished,
        deadline_won: completed.deadline_won,
        join_elapsed: Some(join_elapsed),
        timer: Some(snapshot),
    })
}

fn cancellation_violations(phase_ms: u64, sample: &CancelSample) -> Vec<&'static str> {
    let mut failures = Vec::new();
    let remaining = sample.planned.checked_duration_since(sample.cancelled);
    if [0, 5, 10].contains(&phase_ms)
        && remaining.is_none_or(|remaining| remaining < Duration::from_millis(8))
    {
        failures.push("nominal early phase did not cover at least 8ms real remainder");
    }
    if remaining.is_some_and(|remaining| remaining >= Duration::from_millis(8)) {
        if sample.deadline_won {
            failures.push("deadline won despite at least 8ms remaining when cancelled");
        }
        if sample.task_finished >= sample.planned {
            failures.push("cancelled task did not finish before original deadline");
        }
        if sample
            .task_finished
            .saturating_duration_since(sample.cancelled)
            > Duration::from_millis(5)
        {
            failures.push("cancel-to-task-finished exceeded 5ms");
        }
    }
    if sample.subscription_removed > sample.task_finished {
        failures.push("task finished before its subscription was released");
    }
    failures
}

fn write_cancel_sample(
    file: &mut BufWriter<File>,
    phase_ms: u64,
    repeat: usize,
    sample: &CancelSample,
) -> io::Result<()> {
    let response = sample
        .task_finished
        .checked_duration_since(sample.cancelled);
    writeln!(
        file,
        "{},{phase_ms},{repeat},{},{},{},{},{},{},{},\"{:?}\"",
        sample.mode,
        sample.planned.duration_since(sample.started).as_nanos(),
        sample.cancelled.duration_since(sample.started).as_nanos(),
        sample
            .subscription_removed
            .duration_since(sample.started)
            .as_nanos(),
        sample
            .task_finished
            .duration_since(sample.started)
            .as_nanos(),
        response.map_or_else(
            || "NA".to_owned(),
            |duration| duration.as_nanos().to_string()
        ),
        sample.deadline_won,
        sample.join_elapsed.map_or_else(
            || "NA".to_owned(),
            |duration| duration.as_nanos().to_string()
        ),
        sample.timer
    )?;
    file.flush()
}

#[test]
#[ignore = "real Windows qualification: archive source/EXE and set a fresh WENEED_H1_TIMER_QUALIFICATION_DIR"]
fn qualified_shared_ack_timer_event_cancellation() {
    let root = evidence_root();
    let mut file = create_evidence(&root.join("cancel-phases.csv")).unwrap();
    writeln!(file, "mode,phase_ms,repeat,planned_ns,cancel_ns,removed_ns,task_finished_ns,cancel_to_task_ns,deadline_won,helper_join_ns,snapshot").unwrap();
    let mut failures = Vec::new();
    for repeat in 0..REPEATS {
        for phase_ms in PHASES_MS {
            let (baseline, candidate) = if repeat % 2 == 1 {
                let candidate = candidate_cancel(phase_ms).unwrap();
                let baseline = baseline_cancel(phase_ms).unwrap();
                (baseline, candidate)
            } else {
                let baseline = baseline_cancel(phase_ms).unwrap();
                let candidate = candidate_cancel(phase_ms).unwrap();
                (baseline, candidate)
            };
            write_cancel_sample(&mut file, phase_ms, repeat, &baseline).unwrap();
            write_cancel_sample(&mut file, phase_ms, repeat, &candidate).unwrap();
            let violations = cancellation_violations(phase_ms, &candidate);
            eprintln!(
                "H1_ACK_TIMER_CANCEL phase_ms={phase_ms} repeat={repeat} control={:?} candidate={:?} helper_join={:?} violations={violations:?}",
                baseline
                    .task_finished
                    .checked_duration_since(baseline.cancelled),
                candidate
                    .task_finished
                    .checked_duration_since(candidate.cancelled),
                candidate.join_elapsed
            );
            failures.extend(
                violations
                    .into_iter()
                    .map(|message| format!("phase={phase_ms} repeat={repeat}: {message}")),
            );
        }
    }
    assert!(
        failures.is_empty(),
        "event cancellation qualification failed: {failures:?}"
    );
}

#[derive(Debug)]
struct IsolationResult {
    session: usize,
    ticks: usize,
    cancelled: bool,
}

async fn isolation_session(
    session: usize,
    handle: AckCheckTimerHandle,
    local: CancellationToken,
    endpoint: CancellationToken,
    start: Arc<tokio::sync::Barrier>,
) -> io::Result<IsolationResult> {
    let mut ticks = 0;
    for cycle in 0..3 {
        let registration = handle.register_next_check()?;
        if cycle == 0 {
            start.wait().await;
        }
        let cancelled = tokio::select! {
            biased;
            () = endpoint.cancelled() => true,
            () = local.cancelled() => true,
            tick = registration => {
                tick?;
                false
            },
        };
        if cancelled {
            return Ok(IsolationResult {
                session,
                ticks,
                cancelled: true,
            });
        }
        ticks += 1;
    }
    Ok(IsolationResult {
        session,
        ticks,
        cancelled: false,
    })
}

async fn collect_isolation(
    tasks: &mut tokio::task::JoinSet<io::Result<IsolationResult>>,
) -> io::Result<Vec<IsolationResult>> {
    let mut results = Vec::with_capacity(tasks.len());
    while let Some(result) = tasks.join_next().await {
        results.push(result.map_err(io::Error::other)??);
    }
    Ok(results)
}

async fn isolation_round(
    concurrency: usize,
    handle: &AckCheckTimerHandle,
    endpoint: CancellationToken,
    locals: &[CancellationToken],
    registered: Option<mpsc::Sender<()>>,
) -> io::Result<Vec<IsolationResult>> {
    let start = Arc::new(tokio::sync::Barrier::new(concurrency + 1));
    let mut tasks = tokio::task::JoinSet::new();
    for (session, local) in locals.iter().enumerate() {
        tasks.spawn(isolation_session(
            session,
            handle.clone(),
            local.clone(),
            endpoint.clone(),
            Arc::clone(&start),
        ));
    }
    let outcome = tokio::time::timeout(RUN_LIMIT, async {
        start.wait().await;
        if let Some(registered) = registered {
            registered.send(()).map_err(io::Error::other)?;
        } else {
            endpoint.cancel();
        }
        collect_isolation(&mut tasks).await
    })
    .await;
    match outcome {
        Ok(Ok(results)) => Ok(results),
        failed => {
            abort_and_drain(&mut tasks).await?;
            match failed {
                Ok(Err(error)) => Err(error),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "isolation run limit",
                )),
                Ok(Ok(_)) => unreachable!(),
            }
        }
    }
}

fn isolation_run(root: &Path, concurrency: usize, repeat: usize) -> io::Result<()> {
    let mut timer = AckCheckTimer::new(concurrency)?;
    let handle = timer.handle();
    let locals: Vec<_> = (0..concurrency).map(|_| CancellationToken::new()).collect();
    let endpoint = CancellationToken::new();
    let PhaseControl { registered, worker } = phase_control(locals[0].clone(), 5)?;
    let runtime = current_thread_runtime();
    let local_result = runtime.block_on(isolation_round(
        concurrency,
        &handle,
        endpoint.clone(),
        &locals,
        Some(registered),
    ));
    let cancel_at = worker
        .join()
        .map_err(|_| io::Error::other("isolation canceller panicked"));
    let after_local = handle.snapshot();
    let endpoint_locals: Vec<_> = (0..concurrency).map(|_| CancellationToken::new()).collect();
    let endpoint_result = runtime.block_on(isolation_round(
        concurrency,
        &handle,
        endpoint.clone(),
        &endpoint_locals,
        None,
    ));
    let shutdown = timer.shutdown();
    let terminal = timer.snapshot();
    let mut file =
        create_evidence(&root.join(format!("isolation-c{concurrency}-r{repeat}.txt")))?;
    writeln!(
        file,
        "local={local_result:?}\nendpoint={endpoint_result:?}\ncancel_at={cancel_at:?}\nafter_local={after_local:?}\nterminal={terminal:?}\nhelper_join={shutdown:?}"
    )?;
    file.flush()?;
    let join_elapsed = shutdown?;
    let _ = cancel_at??;
    let local_result = local_result?;
    let endpoint_result = endpoint_result?;
    assert_eq!(local_result.len(), concurrency);
    for result in local_result {
        if result.session == 0 {
            assert!(result.cancelled);
        } else {
            assert_eq!(result.ticks, 3);
            assert!(!result.cancelled);
        }
    }
    assert_eq!(endpoint_result.len(), concurrency);
    assert!(endpoint_result.iter().all(|result| result.cancelled));
    assert_eq!(after_local.active, 0);
    assert!(after_local.helper_alive);
    assert_eq!(terminal.active, 0);
    assert!(!terminal.helper_alive);
    assert_conserved(terminal);
    eprintln!(
        "H1_ACK_TIMER_ISOLATION c={concurrency} repeat={repeat} local_siblings={} endpoint_stopped={} helper_join_us={}",
        concurrency - 1,
        concurrency,
        join_elapsed.as_micros()
    );
    Ok(())
}

#[test]
#[ignore = "real Windows qualification: archive source/EXE and set a fresh WENEED_H1_TIMER_QUALIFICATION_DIR"]
fn qualified_shared_ack_timer_shared_isolation() {
    let root = evidence_root();
    for concurrency in [100, 1000] {
        for repeat in 0..REPEATS {
            isolation_run(&root, concurrency, repeat).unwrap();
        }
    }
}
