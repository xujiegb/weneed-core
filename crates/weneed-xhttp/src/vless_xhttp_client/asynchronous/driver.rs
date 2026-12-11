// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use super::{
    Arc, AsyncDownlinkFuture, AtomicUsize, CancellationToken, DRIVER_DRAIN_BUDGET, DRIVER_WORKERS,
    Duration, EndpointInner, Future, Handle, Instant, JoinSet, Mutex, Notify, Ordering,
    OwnedSemaphorePermit, Runtime, Semaphore, Weak, io,
};
#[cfg(feature = "experimental-h1-async-socks")]
use super::AtomicBool;

/// Owned shared executor. Construct, `block_on` and shut it down on a caller
/// thread outside any Tokio runtime. Native sessions use its two workers;
/// no per-session worker or cancellation linker exists.
pub struct VlessXhttpH1AsyncDriver {
    pub(super) runtime: Option<Runtime>,
    pub inner: Arc<DriverInner>,
    // The runtime owner cannot be moved into one of its Send worker tasks.
    pub(super) owner_thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VlessXhttpH1AsyncDriverSnapshot {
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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VlessXhttpH1AsyncDriverReport {
    pub snapshot: VlessXhttpH1AsyncDriverSnapshot,
    pub duration: Duration,
    pub external_shutdown_helper: bool,
}

pub struct DriverInner {
    #[cfg(feature = "experimental-h1-async-socks")]
    pub(super) runtime_alive: AtomicBool,
    pub handle: Handle,
    pub(super) cancellation: CancellationToken,
    pub(super) capacity: usize,
    pub(super) slots: Arc<Semaphore>,
    pub admission_slots: Arc<Semaphore>,
    pub(super) tasks: AtomicUsize,
    pub(super) peak: AtomicUsize,
    pub(super) started: AtomicUsize,
    pub(super) finished: AtomicUsize,
    pub(super) changed: Notify,
    pub(super) cleanup: Mutex<JoinSet<()>>,
    pub(super) cleanup_panics: AtomicUsize,
    pub(super) cleanup_failures: AtomicUsize,
    pub(super) endpoints: Mutex<Vec<Weak<EndpointInner>>>,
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
    pub(super) fn abort_owned(&self) {
        self.cleanup
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .abort_all();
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

    pub(super) async fn drain(&self) {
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
    }
}

/// A session capacity permit also belongs to retirement tasks. Reusing
/// the slot cannot outrun cleanup even when the application repeatedly drops
/// sessions without explicitly awaiting Close.
pub struct SessionTasks {
    pub(super) driver: Arc<DriverInner>,
    pub permit: Mutex<Option<Arc<OwnedSemaphorePermit>>>,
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
    pub(super) fn retire(&self, future: AsyncDownlinkFuture<()>) {
        let permit = self.permit();
        self.driver.retire(Box::pin(async move {
            let _permit = permit;
            future.await;
        }));
    }
}

impl VlessXhttpH1AsyncDriver {
    /// Creates a fixed two-worker runtime.
    ///
    /// # Errors
    /// Rejects zero or excessive capacity, nested runtimes, or worker construction failure.
    pub fn new(session_capacity: usize) -> io::Result<Self> {
        if session_capacity == 0
            || session_capacity > Semaphore::MAX_PERMITS
            || Handle::try_current().is_ok()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "native H1 driver requires positive capacity and an external owner thread",
            ));
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(DRIVER_WORKERS)
            .thread_name("weneed-h1-client")
            .enable_all()
            .build()?;
        let inner = Arc::new(DriverInner {
            #[cfg(feature = "experimental-h1-async-socks")]
            runtime_alive: AtomicBool::new(true),
            handle: runtime.handle().clone(),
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
            cleanup_panics: AtomicUsize::new(0),
            cleanup_failures: AtomicUsize::new(0),
            endpoints: Mutex::new(Vec::new()),
        });
        Ok(Self {
            runtime: Some(runtime),
            inner,
            owner_thread: std::marker::PhantomData,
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

    #[cfg(feature = "experimental-h1-async-socks")]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn frontend_owner<T: Send + 'static>(
        &self,
        capacity: usize,
    ) -> io::Result<crate::h1_async_frontend_owner::H1FrontendTaskOwner<T>> {
        if capacity == 0 || capacity > self.inner.capacity || self.runtime.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid native frontend task capacity",
            ));
        }
        Ok(crate::h1_async_frontend_owner::H1FrontendTaskOwner::new(
            self.inner.handle.clone(),
            capacity,
        ))
    }

    #[must_use]
    pub fn snapshot(&self) -> VlessXhttpH1AsyncDriverSnapshot {
        self.inner.snapshot(self.runtime.is_some())
    }

    #[cfg(feature = "experimental-h1-async-socks")]
    pub fn observer(&self) -> NativeDriverObserver {
        NativeDriverObserver(Arc::downgrade(&self.inner))
    }

    /// Cancels endpoint admissions, closes sessions, drains owned ACK/cleanup
    /// tasks, joins the timer and finally joins the runtime workers.
    ///
    /// # Errors
    /// Returns timer join failure after endpoint and task cleanup.
    pub fn shutdown(&mut self) -> io::Result<VlessXhttpH1AsyncDriverReport> {
        self.shutdown_with_budget(DRIVER_DRAIN_BUDGET)
    }
}

#[cfg(feature = "experimental-h1-async-socks")]
pub struct NativeDriverObserver(pub(super) Weak<DriverInner>);

#[cfg(feature = "experimental-h1-async-socks")]
impl NativeDriverObserver {
    #[must_use]
    pub fn snapshot(&self) -> Option<VlessXhttpH1AsyncDriverSnapshot> {
        self.0
            .upgrade()
            .map(|inner| inner.snapshot(inner.runtime_alive.load(Ordering::Acquire)))
    }
}

impl DriverInner {
    pub(super) fn snapshot(&self, runtime_alive: bool) -> VlessXhttpH1AsyncDriverSnapshot {
        VlessXhttpH1AsyncDriverSnapshot {
            worker_threads: usize::from(runtime_alive) * DRIVER_WORKERS,
            session_capacity: self.capacity,
            admission_capacity: self.capacity,
            admissions: self.capacity - self.admission_slots.available_permits(),
            endpoint_capacity: self.capacity,
            endpoints: self
                .endpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .filter(|endpoint| endpoint.strong_count() > 0)
                .count(),
            sessions: self.capacity - self.slots.available_permits(),
            tasks: self.tasks.load(Ordering::Acquire),
            task_peak: self.peak.load(Ordering::Acquire),
            tasks_started: self.started.load(Ordering::Acquire),
            tasks_finished: self.finished.load(Ordering::Acquire),
            cleanup_panics: self.cleanup_panics.load(Ordering::Acquire),
            cleanup_failures: self.cleanup_failures.load(Ordering::Acquire),
        }
    }
}
impl VlessXhttpH1AsyncDriver {
    pub(super) fn shutdown_with_budget(
        &mut self,
        budget: Duration,
    ) -> io::Result<VlessXhttpH1AsyncDriverReport> {
        let started = Instant::now();
        if let Some(runtime) = self.runtime.take() {
            self.inner.cancellation.cancel();
            self.inner.slots.close();
            self.inner.admission_slots.close();
            let external_shutdown_helper = Handle::try_current().is_ok();
            let inner = &self.inner;
            let finish = move || {
                let endpoints = inner
                    .endpoints
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .iter()
                    .filter_map(Weak::upgrade)
                    .collect::<Vec<_>>();
                let clean = runtime.block_on(async {
                    let normal = async {
                        for endpoint in endpoints {
                            endpoint.shutdown().await;
                        }
                        inner.drain().await;
                    };
                    if tokio::time::timeout(budget, normal).await.is_ok() {
                        return true;
                    }
                    inner.cleanup_failures.fetch_add(1, Ordering::AcqRel);
                    inner.abort_owned();
                    if tokio::time::timeout(budget, inner.drain()).await.is_err() {
                        // Runtime Drop below aborts and joins its remaining
                        // futures. This is an error path, never a clean report.
                        inner.abort_owned();
                    }
                    false
                });
                drop(runtime);
                #[cfg(feature = "experimental-h1-async-socks")]
                inner.runtime_alive.store(false, Ordering::Release);
                if clean {
                    Ok(())
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "native H1 managed tasks exceeded their drain budget; owned tasks were aborted and the runtime joined",
                    ))
                }
            };
            // A !Send owner may still be dropped inside an external LocalSet.
            // This single transient, joined helper avoids nested block_on and
            // is explicitly counted in the shutdown report. It cannot be a
            // per-session worker or detach after the caller returns.
            if external_shutdown_helper {
                std::thread::scope(|scope| scope.spawn(finish).join())
                    .map_err(|_| io::Error::other("native H1 shutdown helper panicked"))??;
            } else {
                finish()?;
            }
            return Ok(VlessXhttpH1AsyncDriverReport {
                snapshot: self.snapshot(),
                duration: started.elapsed(),
                external_shutdown_helper,
            });
        }
        Ok(VlessXhttpH1AsyncDriverReport {
            snapshot: self.snapshot(),
            duration: started.elapsed(),
            external_shutdown_helper: false,
        })
    }
}

impl Drop for VlessXhttpH1AsyncDriver {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

