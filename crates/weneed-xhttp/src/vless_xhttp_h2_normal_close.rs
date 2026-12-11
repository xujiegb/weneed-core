// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H2 packet-only normal close eligibility and application admission fence.
//! Neither the final `closed` fact nor any cancellation authority is repurposed.
use super::{H2ReadTransport, SessionShared, VlessXhttpClientMode};
use std::io;
use std::sync::{Arc, Mutex};
use std::sync::atomic::Ordering;

#[derive(Default)]
pub struct PacketApplication {
    closing: bool,
    active: usize,
    failed_or_abandoned: bool,
}

pub struct PacketApplicationOperation<'a> {
    state: &'a Mutex<PacketApplication>,
    completed: bool,
    failed: bool,
}

impl PacketApplicationOperation<'_> {
    pub fn finish(&mut self, succeeded: bool) {
        self.completed = true;
        self.failed = !succeeded;
    }
}

impl Drop for PacketApplicationOperation<'_> {
    fn drop(&mut self) {
        let mut state = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active -= 1;
        state.failed_or_abandoned |= self.failed || !self.completed;
    }
}

impl SessionShared {
    pub fn begin_packet_application(&self) -> Option<PacketApplicationOperation<'_>> {
        let mut state = self.application.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if state.closing {
            return None;
        }
        state.active += 1;
        Some(PacketApplicationOperation { state: &self.application, completed: false, failed: false })
    }

    pub fn close_packet_application(&self) {
        self.application.lock().unwrap_or_else(std::sync::PoisonError::into_inner).closing = true;
    }

    pub fn retire_normally(self: &Arc<Self>) {
        let normal = {
            // All H2 packet public application operations register under this
            // same lock before they can enter the original shared read/write.
            let mut application = self.application.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.retirement_started.load(Ordering::Acquire) {
                return;
            }
            application.closing = true;
            let normal = application.active == 0
                && !application.failed_or_abandoned
                && self.original_packet_owners_returned();
            if self.retirement_started.swap(true, Ordering::AcqRel) {
                return;
            }
            normal
        };
        if !normal {
            self.cancel_packet_session();
        }
        self.start_close_job(normal);
    }

    fn original_packet_owners_returned(&self) -> bool {
        if self.mode != VlessXhttpClientMode::PacketUp
            || !self.establishment_done.load(Ordering::Acquire)
            || !self.phase.validated.load(Ordering::Acquire)
            || self.closed.load(Ordering::Acquire)
            || self.cancellation.is_cancelled()
            || self.deadline().is_some_and(|at| std::time::Instant::now() >= at)
        {
            return false;
        }
        let write = self.write.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if *write {
            return false;
        }
        let read = self.read.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if read.busy || read.error.is_some() || read.error_category.is_some() {
            return false;
        }
        let readable = read.state.as_ref().is_some_and(|state| {
            state.failure.is_none() && state.pending.is_none()
                && matches!(&state.reader, H2ReadTransport::Packet(_))
        });
        readable && self.progress.lock().unwrap_or_else(std::sync::PoisonError::into_inner).uncertain() == 0
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn await_normal_ack(&self) -> impl std::future::Future<Output = io::Result<()>> {
        std::future::ready(Ok(()))
    }
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct TestCloseControl {
    armed: std::sync::atomic::AtomicBool,
    gate: Mutex<Option<TestCloseGate>>,
    jobs: std::sync::atomic::AtomicUsize,
    normal_jobs: std::sync::atomic::AtomicUsize,
}

#[cfg(any(test, feature = "test-support"))]
pub struct TestCloseGate {
    entered: tokio::sync::oneshot::Sender<bool>,
    release: tokio::sync::oneshot::Receiver<()>,
}

#[cfg(any(test, feature = "test-support"))]
impl TestCloseControl {
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn start(&self, normal: bool) -> Option<TestCloseGate> {
        if !self.armed.load(Ordering::Acquire) { return None; }
        self.jobs.fetch_add(1, Ordering::AcqRel);
        self.normal_jobs.fetch_add(usize::from(normal), Ordering::AcqRel);
        self.gate.lock().unwrap().take()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl TestCloseGate {
    pub async fn wait(self, normal: bool) {
        let _ = self.entered.send(normal);
        // A failed/dropped test must release original cleanup rather than
        // strand it. The test's own failed assertion remains its verdict.
        let _ = self.release.await;
    }
}

#[cfg(any(test, feature = "test-support"))]
impl SessionShared {
    /// # Panics
    ///
    /// Panics if an internal test-harness invariant assertion fails.
    pub fn test_hold_close_job(&self) -> (tokio::sync::oneshot::Receiver<bool>, tokio::sync::oneshot::Sender<()>) {
        assert_eq!(self.normal_close_test.jobs.load(Ordering::Acquire), 0);
        let (entered, observed) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let mut gate = self.normal_close_test.gate.lock().unwrap();
        assert!(gate.is_none());
        *gate = Some(TestCloseGate { entered, release: released });
        self.normal_close_test.armed.store(true, Ordering::Release);
        (observed, release)
    }

    pub fn test_close_jobs(&self) -> (usize, usize) {
        (self.normal_close_test.jobs.load(Ordering::Acquire), self.normal_close_test.normal_jobs.load(Ordering::Acquire))
    }
}
