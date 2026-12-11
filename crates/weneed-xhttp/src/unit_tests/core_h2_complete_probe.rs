// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Unique-fixture-only gate: observe actual h2 reset before polling DATA.
use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::Notify;
#[derive(Clone, Debug)]
#[allow(
    dead_code,
    reason = "Retain every original poll_reset error fact in failed fixture snapshots"
)]
pub enum ResetResult {
    Reason(h2::Reason),
    Error {
        reason: Option<h2::Reason>,
        remote: bool,
        reset: bool,
        io: bool,
        go_away: bool,
        detail: String,
        truncated: bool,
    },
}
#[derive(Clone, Debug, Default)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent fixture rejection and cleanup facts"
)]
pub struct Snapshot {
    pub claims: usize,
    pub deadline: Option<Instant>,
    pub body_stream: Option<u32>,
    pub body_entered: Option<Instant>,
    pub reset_stream: Option<u32>,
    pub reset_at: Option<Instant>,
    pub reset: Option<ResetResult>,
    pub body_released: Option<Instant>,
    pub forced_release: bool,
    pub deadline_exhausted: bool,
    pub invalid: bool,
}
#[derive(Default)]
pub struct Probe {
    state: Mutex<Snapshot>,
    changed: Notify,
}
fn registry() -> &'static Mutex<BTreeMap<String, Weak<Probe>>> {
    static INDEX: OnceLock<Mutex<BTreeMap<String, Weak<Probe>>>> = OnceLock::new();
    INDEX.get_or_init(Mutex::default)
}
pub struct Registration {
    path: String,
    pub probe: Arc<Probe>,
}
impl Default for Registration {
    fn default() -> Self {
        Self::new()
    }
}

impl Registration {
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = format!(
            "/core-complete_probe-{}-{}/",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let probe = Arc::new(Probe::default());
        registry()
            .lock()
            .unwrap()
            .insert(path.clone(), Arc::downgrade(&probe));
        Self { path, probe }
    }
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.probe.release_for_cleanup();
        registry().lock().unwrap().remove(&self.path);
    }
}
#[must_use]
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn claim(path: &str) -> Option<Arc<Probe>> {
    let probe = registry()
        .lock()
        .unwrap()
        .iter()
        .find(|(prefix, _)| path.starts_with(prefix.as_str()))
        .and_then(|(_, probe)| probe.upgrade());
    if let Some(probe) = &probe {
        let mut state = probe.state.lock().unwrap();
        state.claims += 1;
        state.invalid |= state.claims != 1;
    }
    probe
}
impl Probe {
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn arm(&self, deadline: Instant) {
        let mut state = self.state.lock().unwrap();
        let duplicate = state.deadline.replace(deadline).is_some();
        state.invalid |= duplicate;
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn snapshot(&self) -> Snapshot {
        self.state.lock().unwrap().clone()
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn observed_reset(&self, stream: u32, result: &Result<h2::Reason, h2::Error>) {
        let at = Instant::now();
        let result = match result {
            Ok(reason) => ResetResult::Reason(*reason),
            Err(error) => {
                let detail = format!("{error:?}");
                ResetResult::Error {
                    reason: error.reason(),
                    remote: error.is_remote(),
                    reset: error.is_reset(),
                    io: error.is_io(),
                    go_away: error.is_go_away(),
                    truncated: detail.chars().count() > 512,
                    detail: detail.chars().take(512).collect(),
                }
            }
        };
        let mut state = self.state.lock().unwrap();
        state.invalid |= state.reset.is_some()
            || matches!(
                &result,
                ResetResult::Error {
                    truncated: true,
                    ..
                }
            );
        if state.reset.is_none() {
            state.reset = Some(result);
            state.reset_at = Some(at);
            state.reset_stream = Some(stream);
        }
        drop(state);
        self.changed.notify_waiters();
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub async fn wait_before_body(&self, stream: u32) {
        let deadline = {
            let mut state = self.state.lock().unwrap();
            let duplicate = state.body_stream.replace(stream).is_some();
            state.invalid |= duplicate;
            state.body_entered = Some(Instant::now());
            state.deadline
        };
        let Some(deadline) = deadline else {
            let mut state = self.state.lock().unwrap();
            state.invalid = true;
            state.forced_release = true;
            return;
        };
        let waited = tokio::time::timeout_at(deadline.into(), async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                {
                    let mut state = self.state.lock().unwrap();
                    if state.reset.is_some() || state.forced_release {
                        state.invalid |= state.reset_stream.is_some_and(|actual| actual != stream);
                        state.body_released = Some(Instant::now());
                        return;
                    }
                }
                changed.await;
            }
        })
        .await;
        if waited.is_err() {
            let mut state = self.state.lock().unwrap();
            state.deadline_exhausted = true;
            state.body_released = Some(Instant::now());
        }
        // No synthetic transport error is returned. A fixture timeout is kept
        // as a failed control while the original body/cleanup continue.
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn release_for_cleanup(&self) {
        let mut state = self.state.lock().unwrap();
        if state.body_released.is_none() {
            state.forced_release = true;
        }
        drop(state);
        self.changed.notify_waiters();
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn verify(&self) -> io::Result<Snapshot> {
        let s = self.snapshot();
        if s.claims != 1
            || s.invalid
            || s.forced_release
            || s.deadline_exhausted
            || s.body_stream != s.reset_stream
            || !matches!(s.reset.as_ref(),Some(ResetResult::Reason(reason)) if *reason==h2::Reason::NO_ERROR)
            || s
                .reset_at
                .zip(s.body_released)
                .is_none_or(|(reset, released)| reset > released)
            || s
                .body_entered
                .zip(s.body_released)
                .is_none_or(|(entered, released)| entered > released)
            || s
                .body_released
                .zip(s.deadline)
                .is_none_or(|(released, deadline)| released > deadline)
        {
            return Err(io::Error::other(format!(
                "actual h2 reset gate not proved: {s:?}"
            )));
        }
        Ok(s)
    }
}
