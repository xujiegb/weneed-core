// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    AbortHandle, AckCheckTimer, AckCheckTimerHandle, Arc, AsyncDownlinkFuture,
    AsyncDownlinkTasks, AtomicBool, AtomicUsize, CancellationToken, DRIVER_WORKERS, Duration,
    EndpointInner, Future, Handle, Instant, JoinHandle, JoinSet, Mutex, Notify, Ordering,
    OwnedSemaphorePermit, Runtime, Semaphore, Weak, io,
};
use super::session::cancelled_io;

/// Owned shared executor. Construct, `block_on` and shut it down on a caller
/// thread outside any Tokio runtime. Native sessions use its two workers and
/// one ACK timer helper; no per-session worker or cancellation linker exists.
pub struct VlessXhttpH2AsyncDriver {
    pub(super) runtime: Option<Runtime>,
    pub(super) timer: AckCheckTimer,
    pub inner: Arc<DriverInner>,
    pub(super) observation_budget: Duration,
    // The runtime owner cannot be moved into one of its Send worker tasks.
    pub(super) owner_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VlessXhttpH2AsyncDriverSnapshot {
    pub worker_threads: usize,
    pub session_capacity: usize,
    pub admission_capacity: usize,
    pub admissions: usize,
    pub endpoint_capacity: usize,
    pub endpoints: usize,
    pub sessions: usize,
    pub tasks: usize,
    pub task_peak: usize,
    pub tasks_started: usize,
    pub tasks_finished: usize,
    pub cleanup_panics: usize,
    pub cleanup_failures: usize,
    pub timer_subscriptions: usize,
    pub timer_peak: usize,
    pub timer_registered: u64,
    pub timer_completed: u64,
    pub timer_cancelled: u64,
    pub timer_helper_alive: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXhttpH2AsyncDriverReport {
    pub snapshot: VlessXhttpH2AsyncDriverSnapshot,
    pub duration: Duration,
    pub timer_join_duration: Duration,
    pub external_shutdown_helper: bool,
    /// Original H2 shutdown observation threshold, never an extra abort budget.
    pub shutdown_bound_exceeded: bool,
}

pub struct DriverInner {
    #[cfg(any(test, feature = "test-support"))]
    pub(super) admission50: Arc<crate::core_h2_admission50::Probe>,
    #[cfg(any(test, feature = "test-support"))]
    pub(super) shared_test_pressure: AtomicUsize,
    pub(super) runtime_alive: AtomicBool,
    pub(super) handle: Handle,
    pub(super) timer: AckCheckTimerHandle,
    pub(super) cancellation: CancellationToken,
    pub(super) capacity: usize,
    pub(super) slots: Arc<Semaphore>,
    pub(super) admission_slots: Arc<Semaphore>,
    pub(super) tasks: AtomicUsize,
    pub(super) peak: AtomicUsize,
    pub(super) started: AtomicUsize,
    pub(super) finished: AtomicUsize,
    pub(super) changed: Notify,
    pub(super) cleanup: Mutex<JoinSet<()>>,
    pub(super) aborts: Mutex<Vec<AbortHandle>>,
    pub(super) cleanup_panics: AtomicUsize,
    pub(super) cleanup_failures: AtomicUsize,
    pub(super) endpoints: Mutex<DriverEndpoints>,
}

pub(super) struct DriverEndpoints {
    pub(super) accepting: bool,
    pub(super) entries: Vec<EndpointRegistration>,
}

#[derive(Clone)]
pub(super) struct EndpointRegistration {
    pub(super) endpoint: Weak<EndpointInner>,
    pub(super) drop_submitted: Arc<EndpointDropRegistration>,
}

#[derive(Default)]
pub struct EndpointDropRegistration {
    pub finished: AtomicBool,
    pub(super) changed: Notify,
    #[cfg(any(test, feature = "test-support"))]
    pub wait_observer: Mutex<Option<std::sync::mpsc::Sender<()>>>,
}

impl EndpointDropRegistration {
    pub(super) fn finish(&self) {
        self.finished.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }

    pub(super) async fn wait(&self) {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(observed) = self.wait_observer.lock().unwrap().take() {
            let _ = observed.send(());
        }
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.finished.load(Ordering::Acquire) {
                return;
            }
            changed.await;
        }
    }
}

pub(super) struct TaskGuard(pub(super) Arc<DriverInner>);
impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.0.finished.fetch_add(1, Ordering::AcqRel);
        self.0.tasks.fetch_sub(1, Ordering::AcqRel);
        self.0.changed.notify_waiters();
    }
}

impl DriverInner {
    pub(super) fn join_error(&self, error: &tokio::task::JoinError) {
        if error.is_panic() {
            self.cleanup_panics.fetch_add(1, Ordering::AcqRel);
        } else {
            self.cleanup_failures.fetch_add(1, Ordering::AcqRel);
        }
    }
    pub(super) fn register_abort(&self, task: &JoinHandle<()>) {
        let mut aborts = self
            .aborts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        aborts.retain(|handle| !handle.is_finished());
        aborts.push(task.abort_handle());
    }

    pub(super) fn start(self: &Arc<Self>) -> TaskGuard {
        let current = self.tasks.fetch_add(1, Ordering::AcqRel) + 1;
        self.peak.fetch_max(current, Ordering::AcqRel);
        self.started.fetch_add(1, Ordering::AcqRel);
        TaskGuard(Arc::clone(self))
    }

    pub(super) fn retire(self: &Arc<Self>, future: AsyncDownlinkFuture<()>) {
        let guard = self.start();
        let mut cleanup = self
            .cleanup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Drain only completed entries; a new read must not scan every live
        // session's operation. JoinSet still owns every unfinished future.
        while let Some(result) = cleanup.try_join_next() {
            if let Err(error) = result {
                self.join_error(&error);
            }
        }
        cleanup.spawn_on(
            async move {
                let _guard = guard;
                future.await;
            },
            &self.handle,
        );
    }

    pub async fn drain(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.tasks.load(Ordering::Acquire) == 0 {
                break;
            }
            changed.await;
        }
        let mut cleanup = std::mem::take(
            &mut *self
                .cleanup
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        while let Some(result) = cleanup.join_next().await {
            if let Err(error) = result {
                self.join_error(&error);
            }
        }
        self.aborts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|handle| !handle.is_finished());
    }
}

/// A session capacity permit also belongs to ACK and retirement tasks. Reusing
/// the slot cannot outrun cleanup even when the application repeatedly drops
/// sessions without explicitly awaiting Close.
pub(super) struct SessionTasks {
    pub(super) driver: Arc<DriverInner>,
    pub(super) permit: Mutex<Option<Arc<OwnedSemaphorePermit>>>,
}

impl SessionTasks {
    pub(super) fn permit(&self) -> Option<Arc<OwnedSemaphorePermit>> {
        self.permit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    pub(super) fn release(&self) {
        self.permit
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    }
}

impl AsyncDownlinkTasks for SessionTasks {
    fn cleanup_failed(&self) {
        self.driver.cleanup_failures.fetch_add(1, Ordering::AcqRel);
    }

    fn spawn(&self, future: AsyncDownlinkFuture<()>) -> io::Result<JoinHandle<()>> {
        if self.driver.cancellation.is_cancelled() {
            return Err(cancelled_io());
        }
        let guard = self.driver.start();
        let permit = self.permit();
        let task = self.driver.handle.spawn(async move {
            let (_guard, _permit) = (guard, permit);
            future.await;
        });
        self.driver.register_abort(&task);
        Ok(task)
    }

    fn retire(&self, future: AsyncDownlinkFuture<()>) {
        let permit = self.permit();
        self.driver.retire(Box::pin(async move {
            let _permit = permit;
            future.await;
        }));
    }
}

impl VlessXhttpH2AsyncDriver {
    /// Creates a fixed two-worker runtime and one owned ACK timer.
    ///
    /// # Errors
    /// Rejects zero or excessive capacity, nested runtimes, or worker construction failure.
    pub fn new(session_capacity: usize, observation_budget: Duration) -> io::Result<Self> {
        if session_capacity == 0
            || observation_budget.is_zero()
            || session_capacity > Semaphore::MAX_PERMITS
            || Handle::try_current().is_ok()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "native H2 driver requires positive capacity and an external owner thread",
            ));
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(DRIVER_WORKERS)
            .thread_name("weneed-h2-client")
            .enable_all()
            .build()?;
        let timer = AckCheckTimer::new(session_capacity)?;
        let inner = Arc::new(DriverInner {
            #[cfg(any(test, feature = "test-support"))]
            admission50: Arc::default(),
            #[cfg(any(test, feature = "test-support"))]
            shared_test_pressure: AtomicUsize::new(0),
            runtime_alive: AtomicBool::new(true),
            handle: runtime.handle().clone(),
            timer: timer.handle(),
            cancellation: CancellationToken::new(),
            capacity: session_capacity,
            slots: Arc::new(Semaphore::new(session_capacity)),
            admission_slots: Arc::new(Semaphore::new(session_capacity)),
            tasks: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            started: AtomicUsize::new(0),
            finished: AtomicUsize::new(0),
            changed: Notify::new(),
            cleanup: Mutex::new(JoinSet::new()),
            aborts: Mutex::new(Vec::new()),
            cleanup_panics: AtomicUsize::new(0),
            cleanup_failures: AtomicUsize::new(0),
            endpoints: Mutex::new(DriverEndpoints {
                accepting: true,
                entries: Vec::new(),
            }),
        });
        #[cfg(any(test, feature = "test-support"))]
        {
            inner.admission50.install(
                crate::core_h2_admission50::Kind::DriverAdmission,
                &inner.admission_slots,
            );
            inner.admission50.install(
                crate::core_h2_admission50::Kind::DriverSession,
                &inner.slots,
            );
        }
        Ok(Self {
            runtime: Some(runtime),
            timer,
            inner,
            owner_thread: std::marker::PhantomData,
            observation_budget,
        })
    }

    /// Runs a native caller on this executor. The caller thread's blocking
    /// cost is explicit and shared across its concurrent session futures.
    ///
    /// # Panics
    /// Panics if called from an existing Tokio runtime.
    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.inner.handle.block_on(future)
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn frontend_owner<T: Send + 'static>(
        &self,
        capacity: usize,
    ) -> io::Result<crate::native_frontend_owner::NativeFrontendTaskOwner<T>> {
        if capacity == 0 || capacity > self.inner.capacity || self.runtime.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid native frontend task capacity",
            ));
        }
        Ok(crate::native_frontend_owner::NativeFrontendTaskOwner::new(
            self.inner.handle.clone(),
            capacity,
        ))
    }

    #[must_use]
    pub fn snapshot(&self) -> VlessXhttpH2AsyncDriverSnapshot {
        self.inner.snapshot(self.runtime.is_some())
    }

    pub fn observer(&self) -> NativeDriverObserver {
        NativeDriverObserver(Arc::downgrade(&self.inner))
    }

    /// Cancels endpoint admissions, closes sessions, drains owned ACK/cleanup
    /// tasks, joins the timer and finally joins the runtime workers.
    ///
    /// # Errors
    /// Returns timer join failure after endpoint and task cleanup.
    pub fn shutdown(&mut self) -> io::Result<VlessXhttpH2AsyncDriverReport> {
        self.shutdown_owned()
    }
}

pub struct NativeDriverObserver(pub(super) Weak<DriverInner>);

#[cfg(any(test, feature = "test-support"))]
pub struct SharedPressureTask<T: Send + 'static> {
    pub(super) driver: Arc<DriverInner>,
    pub(super) task: Option<JoinHandle<()>>,
    pub(super) result: Option<tokio::sync::oneshot::Receiver<io::Result<T>>>,
}

#[cfg(any(test, feature = "test-support"))]
impl<T: Send + 'static> SharedPressureTask<T> {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if the test fixture setup, synchronization primitive, or checked unwrap fails.
    pub async fn join(mut self) -> io::Result<T> {
        let joined = self.task.as_mut().expect("original pressure handle").await;
        drop(self.task.take());
        if let Err(error) = joined {
            self.driver.join_error(&error);
            return Err(io::Error::other(error));
        }
        self.result
            .take()
            .expect("original pressure result")
            .await
            .map_err(io::Error::other)?
    }
}

#[cfg(any(test, feature = "test-support"))]
impl<T: Send + 'static> Drop for SharedPressureTask<T> {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let driver = Arc::clone(&self.driver);
            // Dropping a fixture waiter transfers its real join to the same
            // already-existing Core cleanup owner, never detaches the task.
            self.driver.retire(Box::pin(async move {
                if let Err(error) = task.await {
                    driver.join_error(&error);
                }
            }));
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
pub(super) struct SharedPressurePermit(pub(super) Arc<DriverInner>);
#[cfg(any(test, feature = "test-support"))]
impl Drop for SharedPressurePermit {
    fn drop(&mut self) {
        self.0.shared_test_pressure.fetch_sub(1, Ordering::AcqRel);
    }
}

impl NativeDriverObserver {
    #[cfg(any(test, feature = "test-support"))]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn admission50_probe(&self) -> io::Result<Arc<crate::core_h2_admission50::Probe>> {
        let driver = self.0.upgrade().ok_or_else(cancelled_io)?;
        driver.admission50.enable();
        Ok(driver.admission50.clone())
    }
    #[cfg(any(test, feature = "test-support"))]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn spawn_shared_pressure<F, T>(
        &self,
        factory: impl FnOnce(CancellationToken) -> F,
    ) -> io::Result<SharedPressureTask<T>>
    where
        F: Future<Output = io::Result<T>> + Send + 'static,
        T: Send + 'static,
    {
        let driver = self.0.upgrade().ok_or_else(cancelled_io)?;
        if driver.cancellation.is_cancelled() || !driver.runtime_alive.load(Ordering::Acquire) {
            return Err(cancelled_io());
        }
        driver
            .shared_test_pressure
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < 12).then_some(active + 1)
            })
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "shared pressure population is capped at 12",
                )
            })?;
        let pressure = SharedPressurePermit(Arc::clone(&driver));
        let slot = Arc::clone(&driver.slots)
            .try_acquire_owned()
            .map_err(io::Error::other)?;
        let admission = Arc::clone(&driver.admission_slots)
            .try_acquire_owned()
            .map_err(io::Error::other)?;
        if driver.cancellation.is_cancelled() {
            return Err(cancelled_io());
        }
        let future = factory(driver.cancellation.clone());
        eprintln!(
            "H2_SHARED_PRESSURE_TASK|owner=existing_core_driver|future_inline_bytes={}|counts_against_original_session_and_admission=true",
            std::mem::size_of_val(&future)
        );
        let stop = driver.cancellation.clone();
        let guard = driver.start();
        let (send, result) = tokio::sync::oneshot::channel();
        let task = driver.handle.spawn(async move {
            let (_guard, _slot, _admission, _pressure) = (guard, slot, admission, pressure);
            let value = tokio::select! {
                biased;
                () = stop.cancelled() => Err(cancelled_io()),
                value = future => value,
            };
            let _ = send.send(value);
        });
        driver.register_abort(&task);
        Ok(SharedPressureTask {
            driver,
            task: Some(task),
            result: Some(result),
        })
    }

    #[must_use]
    pub fn snapshot(&self) -> Option<VlessXhttpH2AsyncDriverSnapshot> {
        self.0
            .upgrade()
            .map(|inner| inner.snapshot(inner.runtime_alive.load(Ordering::Acquire)))
    }
}

impl DriverInner {
    pub(super) fn snapshot(&self, runtime_alive: bool) -> VlessXhttpH2AsyncDriverSnapshot {
        let timer = self.timer.snapshot();
        VlessXhttpH2AsyncDriverSnapshot {
            worker_threads: usize::from(runtime_alive) * DRIVER_WORKERS,
            session_capacity: self.capacity,
            admission_capacity: self.capacity,
            admissions: self.capacity - self.admission_slots.available_permits(),
            endpoint_capacity: self.capacity,
            endpoints: self
                .endpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entries
                .iter()
                .filter(|entry| entry.endpoint.strong_count() > 0)
                .count(),
            sessions: self.capacity - self.slots.available_permits(),
            tasks: self.tasks.load(Ordering::Acquire),
            task_peak: self.peak.load(Ordering::Acquire),
            tasks_started: self.started.load(Ordering::Acquire),
            tasks_finished: self.finished.load(Ordering::Acquire),
            cleanup_panics: self.cleanup_panics.load(Ordering::Acquire),
            cleanup_failures: self.cleanup_failures.load(Ordering::Acquire),
            timer_subscriptions: timer.active,
            timer_peak: timer.peak,
            timer_registered: timer.registered,
            timer_completed: timer.completed,
            timer_cancelled: timer.cancelled,
            timer_helper_alive: timer.helper_alive,
        }
    }
}
impl VlessXhttpH2AsyncDriver {
    pub(super) fn shutdown_owned(&mut self) -> io::Result<VlessXhttpH2AsyncDriverReport> {
        let started = Instant::now();
        let mut helper = false;
        let mut timer_join_duration = Duration::ZERO;
        if let Some(runtime) = self.runtime.take() {
            self.inner.cancellation.cancel();
            self.inner.slots.close();
            self.inner.admission_slots.close();
            let registrations = {
                let mut endpoints = self
                    .inner
                    .endpoints
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                endpoints.accepting = false;
                endpoints.entries.clone()
            };
            helper = Handle::try_current().is_ok();
            let inner = &self.inner;
            let timer = &mut self.timer;
            let finish = move || {
                runtime.block_on(async {
                    for registration in registrations {
                        if let Some(endpoint) = registration.endpoint.upgrade() {
                            endpoint.shutdown().await;
                        } else {
                            // The last Arc disappears before its destructor
                            // submits cleanup. Wait for that producer before
                            // observing the driver task count as terminal.
                            registration.drop_submitted.wait().await;
                        }
                    }
                    inner.drain().await;
                });
                let joined = timer.shutdown();
                drop(runtime);
                inner.runtime_alive.store(false, Ordering::Release);
                joined
            };
            timer_join_duration = if helper {
                std::thread::scope(|scope| scope.spawn(finish).join()).map_err(|_| {
                    io::Error::other("native H2 external shutdown helper panicked")
                })??
            } else {
                finish()?
            };
        }
        Ok(VlessXhttpH2AsyncDriverReport {
            snapshot: self.snapshot(),
            duration: started.elapsed(),
            timer_join_duration,
            external_shutdown_helper: helper,
            shutdown_bound_exceeded: started.elapsed() > self.observation_budget,
        })
    }
}

impl Drop for VlessXhttpH2AsyncDriver {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

