// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! One owned high-resolution worker for the experimental client's ACK checks.
//!
//! This is deliberately not a general deadline service. Every registration
//! receives a deadline twenty milliseconds after registration, with both the
//! clock read and insertion under the same lock. Consequently a newly inserted
//! deadline can never precede a deadline on which the worker is already sleeping.
//! Cancellation belongs to the caller: select the real cancellation future and
//! drop the registration. Only final worker shutdown can retain one sleep's
//! remaining duration, and the owner must join and account for that duration.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

pub const ACK_CHECK_INTERVAL: Duration = Duration::from_millis(20);
const HELPER_STACK_BYTES: usize = 128 * 1024;

type RegistrationKey = (Instant, u64);

#[derive(Clone, Copy)]
#[cfg_attr(any(test, feature = "experimental-h1-async-client"), derive(Debug))]
pub struct AckCheckTick {
    pub registration_id: u64,
    pub planned_deadline: Instant,
    pub observed_at: Instant,
    pub notified_at: Instant,
}

// Non-test H2-only code still carries the exact original timing metadata.
// Preserve its existing Debug field names while leaving timer sampling intact.
#[cfg(not(any(any(test, feature = "test-support"), feature = "experimental-h1-async-client")))]
impl std::fmt::Debug for AckCheckTick {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AckCheckTick")
            .field("registration_id", &self.registration_id)
            .field("planned_deadline", &self.planned_deadline)
            .field("observed_at", &self.observed_at)
            .field("notified_at", &self.notified_at)
            .finish()
    }
}

/// `active` includes notified futures until they are consumed or dropped.
/// `registered == active + completed + cancelled` at every snapshot.
/// `fired` counts successful notifications, including an unconsumed notification
/// that the caller subsequently drops; it is not a disjoint terminal category.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AckCheckTimerSnapshot {
    pub capacity: usize,
    pub active: usize,
    pub peak: usize,
    pub queued: usize,
    pub registered: u64,
    pub completed: u64,
    pub cancelled: u64,
    pub fired: u64,
    pub batches: u64,
    pub sleeps: u64,
    pub idle_waits: u64,
    pub helper_alive: bool,
    pub accepting: bool,
}

struct Registry {
    entries: BTreeMap<RegistrationKey, oneshot::Sender<AckCheckTick>>,
    next_id: u64,
    snapshot: AckCheckTimerSnapshot,
    failure: Option<&'static str>,
}

struct Inner {
    registry: Mutex<Registry>,
    changed: Condvar,
    #[cfg(test)]
    observer: Option<std::sync::mpsc::Sender<WorkerEvent>>,
    #[cfg(test)]
    gate: Mutex<Option<TestGate>>,
}

impl Inner {
    fn new(capacity: usize) -> Self {
        Self {
            registry: Mutex::new(Registry {
                entries: BTreeMap::new(),
                next_id: 0,
                snapshot: AckCheckTimerSnapshot {
                    capacity,
                    accepting: true,
                    helper_alive: true,
                    ..AckCheckTimerSnapshot::default()
                },
                failure: None,
            }),
            changed: Condvar::new(),
            #[cfg(test)]
            observer: None,
            #[cfg(test)]
            gate: Mutex::new(None),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Registry> {
        match self.registry.lock() {
            Ok(registry) => registry,
            Err(poisoned) => {
                let mut registry = poisoned.into_inner();
                registry.snapshot.accepting = false;
                registry.failure = Some("ACK check timer registry was poisoned");
                registry
            }
        }
    }

    fn stop(&self) {
        let entries = {
            let mut registry = self.lock();
            registry.snapshot.accepting = false;
            std::mem::take(&mut registry.entries)
        };
        // Receiver wakeups may reenter a registration's Drop implementation.
        drop(entries);
        self.changed.notify_all();
    }

    fn stopped_error(&self) -> io::Error {
        let registry = self.lock();
        match registry.failure {
            Some(message) => io::Error::other(message),
            None => io::Error::new(io::ErrorKind::BrokenPipe, "ACK check timer is stopped"),
        }
    }

    fn snapshot(&self) -> AckCheckTimerSnapshot {
        let registry = self.lock();
        AckCheckTimerSnapshot {
            queued: registry.entries.len(),
            ..registry.snapshot
        }
    }

    fn release(&self, key: RegistrationKey, consumed: bool) {
        let sender = {
            let mut registry = self.lock();
            let sender = registry.entries.remove(&key);
            registry.snapshot.active -= 1;
            if consumed {
                registry.snapshot.completed += 1;
            } else {
                registry.snapshot.cancelled += 1;
            }
            sender
        };
        drop(sender);
    }

    #[cfg(test)]
    fn observe(&self, event: WorkerEvent) {
        if let Some(observer) = &self.observer {
            let _ = observer.send(event);
        }
    }

    #[cfg(test)]
    fn gate(&self, point: GatePoint) {
        let gate = {
            let mut gate = self.gate.lock().unwrap();
            if gate.as_ref().is_some_and(|gate| gate.point == point) {
                gate.take()
            } else {
                None
            }
        };
        if let Some(gate) = gate {
            gate.entered.send(()).unwrap();
            gate.release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
    }
}

pub struct AckCheckTimer {
    inner: Arc<Inner>,
    worker: Option<JoinHandle<()>>,
}

impl AckCheckTimer {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn new(capacity: usize) -> io::Result<Self> {
        if capacity == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ACK check timer capacity must be positive",
            ));
        }
        Self::start(Inner::new(capacity))
    }

    fn start(inner: Inner) -> io::Result<Self> {
        let inner = Arc::new(inner);
        let worker_inner = Arc::clone(&inner);
        let worker = thread::Builder::new()
            .name("weneed-h1-ack-timer".to_owned())
            .stack_size(HELPER_STACK_BYTES)
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_worker(&worker_inner);
                }));
                let entries = {
                    let mut registry = worker_inner.lock();
                    registry.snapshot.accepting = false;
                    registry.snapshot.helper_alive = false;
                    if result.is_err() {
                        registry.failure = Some("ACK check timer worker panicked");
                    }
                    std::mem::take(&mut registry.entries)
                };
                drop(entries);
                worker_inner.changed.notify_all();
            })?;
        Ok(Self {
            inner,
            worker: Some(worker),
        })
    }

    #[must_use]
    pub fn handle(&self) -> AckCheckTimerHandle {
        AckCheckTimerHandle {
            inner: Arc::clone(&self.inner),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn snapshot(&self) -> AckCheckTimerSnapshot {
        self.inner.snapshot()
    }

    /// Stops admission, releases queued waiters and joins the unique worker.
    ///
    /// Invoke from the driver's synchronous owner, outside its async executor.
    /// The returned duration includes a previously started sleep's remainder.
    /// Live registrations remain counted until their callers consume/drop them.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn shutdown(&mut self) -> io::Result<Duration> {
        let started = Instant::now();
        self.inner.stop();
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("ACK check timer worker join failed"))?;
        }
        let failure = self.inner.lock().failure;
        if let Some(message) = failure {
            return Err(io::Error::other(message));
        }
        Ok(started.elapsed())
    }
}

impl Drop for AckCheckTimer {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[derive(Clone)]
pub struct AckCheckTimerHandle {
    inner: Arc<Inner>,
}

impl AckCheckTimerHandle {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn register_next_check(&self) -> io::Result<AckCheckRegistration> {
        let (sender, receiver) = oneshot::channel();
        #[cfg(feature = "experimental-h2-async")]
        let registered;
        let key = {
            let mut registry = self.inner.lock();
            if !registry.snapshot.accepting {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    registry.failure.unwrap_or("ACK check timer is stopped"),
                ));
            }
            if registry.snapshot.active >= registry.snapshot.capacity {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "ACK check timer registration budget is exhausted",
                ));
            }
            let id = registry
                .next_id
                .checked_add(1)
                .ok_or_else(|| io::Error::other("ACK check timer registration id exhausted"))?;
            // Keep this clock read inside the insertion lock. A deadline
            // prepared before lock acquisition could invalidate sleep ordering.
            let registered_at = Instant::now();
            #[cfg(feature = "experimental-h2-async")]
            {
                registered = registered_at;
            }
            let deadline = registered_at
                .checked_add(ACK_CHECK_INTERVAL)
                .ok_or_else(|| io::Error::other("ACK check timer deadline overflowed"))?;
            let key = (deadline, id);
            registry.entries.insert(key, sender);
            registry.next_id = id;
            registry.snapshot.active += 1;
            registry.snapshot.peak = registry.snapshot.peak.max(registry.snapshot.active);
            registry.snapshot.registered += 1;
            key
        };
        self.inner.changed.notify_one();
        Ok(AckCheckRegistration {
            inner: Arc::clone(&self.inner),
            key,
            #[cfg(feature = "experimental-h2-async")]
            registered,
            receiver,
            released: false,
        })
    }

    #[must_use]
    pub fn snapshot(&self) -> AckCheckTimerSnapshot {
        self.inner.snapshot()
    }
}

pub struct AckCheckRegistration {
    inner: Arc<Inner>,
    key: RegistrationKey,
    #[cfg(feature = "experimental-h2-async")]
    registered: Instant,
    receiver: oneshot::Receiver<AckCheckTick>,
    released: bool,
}

impl AckCheckRegistration {
    #[cfg(feature = "experimental-h2-async")]
    #[must_use]
    pub fn registered_at(&self) -> Instant {
        self.registered
    }

    #[cfg(feature = "experimental-h2-async")]
    #[must_use]
    pub fn registration_id(&self) -> u64 {
        self.key.1
    }

    #[must_use]
    pub fn planned_deadline(&self) -> Instant {
        self.key.0
    }

    fn release(&mut self, consumed: bool) {
        if !self.released {
            self.released = true;
            self.inner.release(self.key, consumed);
        }
    }
}

impl Future for AckCheckRegistration {
    type Output = io::Result<AckCheckTick>;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        if self.released {
            return Poll::Ready(Err(io::Error::other(
                "ACK check registration was polled after completion",
            )));
        }
        match Pin::new(&mut self.receiver).poll(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.release(true);
                Poll::Ready(result.map_err(|_| self.inner.stopped_error()))
            }
        }
    }
}

impl Drop for AckCheckRegistration {
    fn drop(&mut self) {
        self.release(false);
    }
}

fn run_worker(inner: &Inner) {
    loop {
        let (due, sleep_until) = {
            let mut registry = inner.lock();
            while registry.snapshot.accepting && registry.entries.is_empty() {
                registry.snapshot.idle_waits += 1;
                #[cfg(test)]
                inner.observe(WorkerEvent::Idle);
                registry = match inner.changed.wait(registry) {
                    Ok(registry) => registry,
                    Err(poisoned) => {
                        let mut registry = poisoned.into_inner();
                        registry.snapshot.accepting = false;
                        registry.failure = Some("ACK check timer registry was poisoned");
                        registry
                    }
                };
            }
            if !registry.snapshot.accepting {
                return;
            }
            let now = Instant::now();
            let mut due = Vec::new();
            while registry
                .entries
                .first_key_value()
                .is_some_and(|(key, _)| key.0 <= now)
            {
                if let Some((key, sender)) = registry.entries.pop_first() {
                    due.push((key, sender, now));
                }
            }
            if due.is_empty() {
                let deadline = registry.entries.first_key_value().map(|(key, _)| key.0);
                (due, deadline)
            } else {
                registry.snapshot.batches += 1;
                (due, None)
            }
        };
        if let Some(deadline) = sleep_until {
            #[cfg(test)]
            inner.observe(WorkerEvent::SleepSelected(deadline));
            #[cfg(test)]
            inner.gate(GatePoint::BeforeSleep);
            if deadline > Instant::now() {
                inner.lock().snapshot.sleeps += 1;
                // Acquiring the observation lock must not refresh the deadline.
                if let Some(remaining) = deadline.checked_duration_since(Instant::now())
                    && !remaining.is_zero()
                {
                    thread::sleep(remaining);
                }
            }
        } else {
            #[cfg(test)]
            inner.gate(GatePoint::BeforeNotify);
            let mut fired = 0;
            for (key, sender, observed_at) in due {
                let tick = AckCheckTick {
                    registration_id: key.1,
                    planned_deadline: key.0,
                    observed_at,
                    notified_at: Instant::now(),
                };
                if sender.send(tick).is_ok() {
                    fired += 1;
                }
            }
            inner.lock().snapshot.fired += fired;
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug)]
enum WorkerEvent {
    Idle,
    SleepSelected(Instant),
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GatePoint {
    BeforeSleep,
    BeforeNotify,
}

#[cfg(test)]
struct TestGate {
    point: GatePoint,
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
}

#[cfg(test)]
#[path = "unit_tests/inline/xhttp_h1_async_timer_tests.rs"]
mod tests;
