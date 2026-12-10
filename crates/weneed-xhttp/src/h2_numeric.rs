// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Fixed-space client-local numeric observations. No remote time subtraction.
use std::future::Future;
use std::sync::Mutex;
use std::time::Instant;

/// Durations are local elapsed nanoseconds, including scheduler/IO time.
/// `None` means no completed observation; an observed zero remains `Some(0)`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H2LocalTimingReport {
    pub started: u64,
    pub finished: u64,
    pub succeeded: u64,
    pub failed_or_dropped: u64,
    pub active: u64,
    pub peak_active: u64,
    pub total_ns: Option<u64>,
    pub last_ns: Option<u64>,
    pub peak_ns: Option<u64>,
}

#[derive(Default)]
pub struct Timing(Mutex<H2LocalTimingReport>);
impl Timing {
    pub fn snapshot(&self) -> H2LocalTimingReport {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub fn begin(&self) -> TimingGuard<'_> {
        let at = Instant::now();
        let mut s = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.started = s.started.saturating_add(1);
        s.active = s.active.saturating_add(1);
        s.peak_active = s.peak_active.max(s.active);
        TimingGuard {
            timing: self,
            at,
            succeeded: false,
        }
    }
}
pub struct TimingGuard<'a> {
    timing: &'a Timing,
    at: Instant,
    succeeded: bool,
}
impl TimingGuard<'_> {
    pub fn succeed(mut self) {
        self.succeeded = true;
    }
}
impl Drop for TimingGuard<'_> {
    fn drop(&mut self) {
        let ns = u64::try_from(self.at.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut s = self
            .timing
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        s.finished = s.finished.saturating_add(1);
        s.active = s.active.saturating_sub(1);
        if self.succeeded {
            s.succeeded = s.succeeded.saturating_add(1);
        } else {
            s.failed_or_dropped = s.failed_or_dropped.saturating_add(1);
        }
        s.total_ns = Some(s.total_ns.unwrap_or(0).saturating_add(ns));
        s.last_ns = Some(ns);
        s.peak_ns = Some(s.peak_ns.unwrap_or(0).max(ns));
    }
}

/// Counts one episode per original future, beginning only on actual Pending.
/// Ready ends the episode even if its inner result is an error; dropped means
/// cancellation/abandonment, not a fabricated successful capacity grant.
pub async fn observe_pending<F: Future>(future: F, timing: Option<&Timing>) -> F::Output {
    let mut episode = None;
    let mut future = std::pin::pin!(future);
    let result = std::future::poll_fn(|cx| {
        let result = future.as_mut().poll(cx);
        if result.is_pending() && episode.is_none() {
            episode = timing.map(Timing::begin);
        }
        result
    })
    .await;
    if let Some(episode) = episode {
        episode.succeed();
    }
    result
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct H2NumericReport {
    /// Original platform TCP connect plus `TCP_NODELAY` setup, excluding lease/TLS.
    pub reality_tcp_connect_setup: H2LocalTimingReport,
    /// Original TLS drive and validation/publication checks; not pure crypto CPU.
    pub reality_tls_drive_validate: H2LocalTimingReport,
    /// Original h2 `SendStream::poll_capacity` Pending episodes.
    pub send_capacity_pending: H2LocalTimingReport,
    /// DATA waits for bounded consumer queue admission before `release_capacity`.
    /// Does NOT assert local/remote receive-window exhaustion or peer receipt.
    pub receive_credit_queue_pending: H2LocalTimingReport,
}
#[derive(Default)]
pub struct H2NumericCounters {
    pub reality_tcp_connect_setup: Timing,
    pub reality_tls_drive_validate: Timing,
    pub send_capacity_pending: Timing,
    pub receive_credit_queue_pending: Timing,
}
impl H2NumericCounters {
    pub fn snapshot(&self) -> H2NumericReport {
        H2NumericReport {
            reality_tcp_connect_setup: self.reality_tcp_connect_setup.snapshot(),
            reality_tls_drive_validate: self.reality_tls_drive_validate.snapshot(),
            send_capacity_pending: self.send_capacity_pending.snapshot(),
            receive_credit_queue_pending: self.receive_credit_queue_pending.snapshot(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};
    #[test]
    fn numeric_ready_future_has_no_synthetic_pending() {
        let t = Timing::default();
        let mut future = std::pin::pin!(observe_pending(std::future::ready(7), Some(&t)));
        assert_eq!(
            future
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(7)
        );
        assert_eq!(t.snapshot(), H2LocalTimingReport::default());
    }
    #[test]
    fn numeric_repeated_pending_drop_is_one_balanced_episode() {
        let t = Timing::default();
        {
            let mut future =
                std::pin::pin!(observe_pending(std::future::pending::<()>(), Some(&t)));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(future.as_mut().poll(&mut cx).is_pending());
            assert!(future.as_mut().poll(&mut cx).is_pending());
            let s = t.snapshot();
            assert_eq!(
                (s.started, s.active, s.finished, s.total_ns),
                (1, 1, 0, None)
            );
        }
        let s = t.snapshot();
        assert_eq!(
            (s.started, s.active, s.finished, s.failed_or_dropped),
            (1, 0, 1, 1)
        );
        assert_eq!(s.last_ns, s.total_ns);
        assert!(s.total_ns.is_some());
    }
    #[test]
    fn numeric_pending_ready_counts_terminal_inner_error_without_grant_claim() {
        let t = Timing::default();
        let mut first = true;
        let original = std::future::poll_fn(|_| {
            if first {
                first = false;
                Poll::Pending
            } else {
                Poll::Ready(Err::<(), _>("original error"))
            }
        });
        let mut future = std::pin::pin!(observe_pending(original, Some(&t)));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut cx).is_pending());
        assert_eq!(
            future.as_mut().poll(&mut cx),
            Poll::Ready(Err("original error"))
        );
        let s = t.snapshot();
        assert_eq!((s.started, s.finished, s.active, s.succeeded), (1, 1, 0, 1));
    }
}
