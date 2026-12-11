// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded fixture-only view of ORIGINAL h2 flow controls and actual waits.
use super::receipts_registry::ParentDriverCounters;
use super::{Arc, AtomicU64, Instant, Mutex, Notify, Ordering, Poll, fmt, io};
use std::sync::{OnceLock, Weak};

pub const SERVER_WINDOW: usize = 1 << 20;
pub const CLIENT_WINDOW: usize = 65_535;
const MAX_GATES: usize = 8;
const MAX_EVENTS: usize = 1024;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Upload,
    Download,
}
#[derive(Clone, Debug)]
pub struct Event {
    pub at: Instant,
    pub role: &'static str,
    pub stream: u32,
    pub id: u64,
    pub state: &'static str,
    pub last_polled: Instant,
    pub capacity_before: Option<usize>,
    pub capacity_after: Option<usize>,
    pub ready_capacity: Option<usize>,
}
#[derive(Clone, Debug)]
pub struct CreditFact {
    pub stream: u32,
    pub bytes: usize,
    pub invoked: Instant,
    pub returned: Instant,
    pub before: FlowFact,
    pub after: FlowFact,
    pub succeeded: bool,
}
pub(super) struct CreditStart {
    stream: u32,
    bytes: usize,
    invoked: Instant,
    before: FlowFact,
}
#[derive(Clone, Debug)]
pub struct FlowFact {
    pub stream: u32,
    pub available: isize,
    pub used: usize,
}
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub client_owner_id: Option<u64>,
    pub client_stream: Option<u32>,
    pub server_stream: Option<u32>,
    pub client_flow: Option<FlowFact>,
    pub server_flow: Option<FlowFact>,
    pub client_pending: usize,
    pub server_pending: usize,
    pub events: Vec<Event>,
    pub target_held: bool,
    pub released: Option<Instant>,
    pub forced_release: bool,
    pub invalid: bool,
    pub consumer_read_invoked: Option<Instant>,
    pub client_credit_calls: u64,
    pub client_credit_bytes: u64,
    pub client_credit_errors: u64,
    pub first_credit_after_consumer: Option<CreditFact>,
    pub last_credit: Option<CreditFact>,
}
impl Snapshot {
    #[must_use]
    pub fn zero_capacity_pending(&self, role: &str) -> bool {
        self.events.iter().any(|event| {
            event.role == role
                && event.state == "pending"
                && event.capacity_after == Some(0)
                && !self
                    .events
                    .iter()
                    .any(|other| other.id == event.id && other.state != "pending")
        })
    }
}
#[derive(Default)]
struct State {
    snapshot: Snapshot,
    client_flow: Option<h2::FlowControl>,
    server_flow: Option<h2::FlowControl>,
    counters: Option<Arc<ParentDriverCounters>>,
}
pub struct Probe {
    pub direction: Direction,
    path: String,
    state: Mutex<State>,
    changed: Notify,
    next_wait: AtomicU64,
}
impl fmt::Debug for Probe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoreWindowProbe")
            .field("direction", &self.direction)
            .finish_non_exhaustive()
    }
}
fn registry() -> &'static Mutex<Vec<Weak<Probe>>> {
    static ALL: OnceLock<Mutex<Vec<Weak<Probe>>>> = OnceLock::new();
    ALL.get_or_init(Mutex::default)
}
impl Probe {
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn consumer_read_invoked(&self) {
        let at = Instant::now();
        let mut state = self.state.lock().unwrap();
        if state.snapshot.consumer_read_invoked.replace(at).is_some() {
            state.snapshot.invalid = true;
        }
    }
    pub(super) fn credit_begin(flow: &h2::FlowControl, bytes: usize) -> CreditStart {
        let before = FlowFact {
            stream: flow.stream_id().as_u32(),
            available: flow.available_capacity(),
            used: flow.used_capacity(),
        };
        CreditStart {
            stream: before.stream,
            bytes,
            invoked: Instant::now(),
            before,
        }
    }
    pub(super) fn credit_end(
        &self,
        start: CreditStart,
        flow: &h2::FlowControl,
        result: &Result<(), h2::Error>,
    ) {
        let returned = Instant::now();
        let after = FlowFact {
            stream: flow.stream_id().as_u32(),
            available: flow.available_capacity(),
            used: flow.used_capacity(),
        };
        let fact = CreditFact {
            stream: start.stream,
            bytes: start.bytes,
            invoked: start.invoked,
            returned,
            before: start.before,
            after,
            succeeded: result.is_ok(),
        };
        let mut state = self.state.lock().unwrap();
        let s = &mut state.snapshot;
        s.client_credit_calls += 1;
        if fact.succeeded {
            s.client_credit_bytes += fact.bytes as u64;
        } else {
            s.client_credit_errors += 1;
        }
        if s.first_credit_after_consumer.is_none()
            && fact.succeeded
            && s.consumer_read_invoked.is_some_and(|at| fact.invoked >= at)
        {
            s.first_credit_after_consumer = Some(fact.clone());
        }
        s.last_credit = Some(fact);
        drop(state);
        self.changed.notify_waiters();
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn register(direction: Direction) -> io::Result<Arc<Self>> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let probe = Arc::new(Self {
            direction,
            path: format!(
                "/core-window_probe-{}-{}/",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ),
            state: Mutex::default(),
            changed: Notify::new(),
            next_wait: AtomicU64::new(1),
        });
        let mut all = registry().lock().unwrap();
        all.retain(|p| p.strong_count() != 0);
        if all.len() == MAX_GATES {
            return Err(io::Error::other("window_probe registry limit"));
        }
        all.push(Arc::downgrade(&probe));
        Ok(probe)
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn lookup(path: &str) -> Option<Arc<Self>> {
        registry()
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .find(|p| path.starts_with(&p.path))
    }
    pub(super) fn for_counters(counters: Option<&ParentDriverCounters>) -> Option<Arc<Self>> {
        let counters = counters?;
        registry()
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .find(|p| {
                p.state
                    .lock()
                    .unwrap()
                    .counters
                    .as_ref()
                    .is_some_and(|held| std::ptr::eq(Arc::as_ptr(held), counters))
            })
    }
    pub(super) fn bind_client(&self, counters: &Arc<ParentDriverCounters>, flow: &h2::FlowControl) {
        let mut state = self.state.lock().unwrap();
        if state.client_flow.is_some() {
            state.snapshot.invalid = true;
            return;
        }
        state.snapshot.client_owner_id = Some(counters.control_owner_id.load(Ordering::Relaxed));
        state.snapshot.client_stream = Some(flow.stream_id().as_u32());
        state.counters = Some(counters.clone());
        state.client_flow = Some(flow.clone());
        drop(state);
        self.changed.notify_waiters();
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn bind_server(&self, flow: &h2::FlowControl) {
        let mut state = self.state.lock().unwrap();
        if state.server_flow.is_some() {
            state.snapshot.invalid = true;
            return;
        }
        state.snapshot.server_stream = Some(flow.stream_id().as_u32());
        state.server_flow = Some(flow.clone());
        drop(state);
        self.changed.notify_waiters();
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn snapshot(&self) -> Snapshot {
        let (mut snapshot, client, server) = {
            let s = self.state.lock().unwrap();
            (
                s.snapshot.clone(),
                s.client_flow.clone(),
                s.server_flow.clone(),
            )
        };
        let fact = |flow: h2::FlowControl| FlowFact {
            stream: flow.stream_id().as_u32(),
            available: flow.available_capacity(),
            used: flow.used_capacity(),
        };
        snapshot.client_flow = client.map(fact);
        snapshot.server_flow = server.map(fact);
        snapshot
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn clear_observation_owners(&self) {
        let mut s = self.state.lock().unwrap();
        s.client_flow = None;
        s.server_flow = None;
        s.counters = None;
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn hold_target(&self) {
        self.state.lock().unwrap().snapshot.target_held = true;
        self.changed.notify_waiters();
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn release(&self, forced: bool) {
        let mut s = self.state.lock().unwrap();
        if s.snapshot.released.is_none() {
            s.snapshot.released = Some(Instant::now());
        }
        s.snapshot.forced_release |= forced;
        drop(s);
        self.changed.notify_waiters();
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn released(&self) -> bool {
        self.state.lock().unwrap().snapshot.released.is_some()
    }
    pub async fn wait_release(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.released() {
                return;
            }
            changed.await;
        }
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn server_credit(&self, length: usize, debt: &mut usize) -> usize {
        if self.direction != Direction::Upload {
            return length;
        }
        if self.state.lock().unwrap().snapshot.released.is_some() {
            let credit = length + *debt;
            *debt = 0;
            credit
        } else {
            *debt += length;
            0
        }
    }
    pub fn wait(self: &Arc<Self>, role: &'static str, stream: u32) -> Wait {
        Wait {
            probe: self.clone(),
            role,
            stream,
            id: self.next_wait.fetch_add(1, Ordering::Relaxed),
            pending: false,
            ready: false,
        }
    }
    fn event(
        &self,
        role: &'static str,
        stream: u32,
        id: u64,
        event: &'static str,
        capacity: (Option<usize>, Option<usize>, Option<usize>),
    ) {
        let (capacity_before, capacity_after, ready_capacity) = capacity;
        let mut s = self.state.lock().unwrap();
        let active = if role == "client_send" {
            &mut s.snapshot.client_pending
        } else {
            &mut s.snapshot.server_pending
        };
        if event == "pending" {
            *active += 1;
        } else {
            *active = active
                .checked_sub(1)
                .expect("wait terminal without actual Pending");
        }
        if s.snapshot.events.len() == MAX_EVENTS {
            s.snapshot.invalid = true;
        } else {
            s.snapshot.events.push(Event {
                at: Instant::now(),
                role,
                stream,
                id,
                state: event,
                last_polled: Instant::now(),
                capacity_before,
                capacity_after,
                ready_capacity,
            });
        }
        drop(s);
        self.changed.notify_waiters();
    }
    fn refresh_pending(&self, id: u64, before: usize, after: usize) {
        let mut state = self.state.lock().unwrap();
        if let Some(event) = state
            .snapshot
            .events
            .iter_mut()
            .find(|event| event.id == id && event.state == "pending")
        {
            event.last_polled = Instant::now();
            event.capacity_before = Some(before);
            event.capacity_after = Some(after);
        } else {
            state.snapshot.invalid = true;
        }
    }
}
pub struct Wait {
    probe: Arc<Probe>,
    role: &'static str,
    stream: u32,
    id: u64,
    pending: bool,
    ready: bool,
}
impl Wait {
    pub fn poll(
        &mut self,
        result: &Poll<Option<Result<usize, h2::Error>>>,
        before: usize,
        after: usize,
    ) {
        let ready = match result {
            Poll::Ready(Some(Ok(value))) => Some(*value),
            _ => None,
        };
        match result {
            Poll::Pending if !self.pending => {
                self.pending = true;
                self.probe.event(
                    self.role,
                    self.stream,
                    self.id,
                    "pending",
                    (Some(before), Some(after), ready),
                );
            }
            Poll::Ready(_) if self.pending && !self.ready => {
                self.ready = true;
                self.probe.event(
                    self.role,
                    self.stream,
                    self.id,
                    "ready",
                    (Some(before), Some(after), ready),
                );
            }
            Poll::Pending => self.probe.refresh_pending(self.id, before, after),
            Poll::Ready(_) => (),
        }
    }
}
impl Drop for Wait {
    fn drop(&mut self) {
        if self.pending && !self.ready {
            self.probe
                .event(self.role, self.stream, self.id, "dropped", (None, None, None));
        }
    }
}
