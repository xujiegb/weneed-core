// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Transport-neutral observations at existing ACK execution boundaries.
//!
//! Recording never schedules a check, changes an ACK decision, performs I/O,
//! or modifies a deadline/cancellation authority. Producers supply actual
//! captured timestamps; an observer must not reconstruct missing events.

use std::cell::RefCell;
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckCheckCause {
    Initial,
    Periodic,
    Progress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AckWaitObservation {
    pub registered: Instant,
    pub planned: Instant,
    /// The real shared timer registration id, absent for a Sync clock wait.
    pub timer_registration_id: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AckTimingEvent {
    Started {
        at: Instant,
    },
    WaitRegistered(AckWaitObservation),
    CheckStarted {
        cause: AckCheckCause,
        at: Instant,
        timer_registration_id: Option<u64>,
    },
    CheckFinished {
        cause: AckCheckCause,
        at: Instant,
    },
    /// The ACK thread/future exited. This event is not a join receipt.
    Exited {
        at: Instant,
    },
    /// Published only after the original thread/task handle was actually joined.
    Joined {
        at: Instant,
        panicked: bool,
    },
    /// An original owner failure, distinct from the result of joining it.
    Failed {
        at: Instant,
        category: &'static str,
    },
}

pub trait AckTimingObserver: Send + Sync {
    /// Bounded metadata recording only; never wait, spawn work, or do I/O here.
    fn record(&self, event: AckTimingEvent);
}

thread_local! {
    static SYNC_ACK_OBSERVER: RefCell<Option<Arc<dyn AckTimingObserver>>> = const { RefCell::new(None) };
}

/// Construction-only scope on the existing dedicated Sync caller thread.
/// Workers capture once and retain their Arc explicitly. Native never uses it.
pub fn enter_sync_ack_observation(
    observer: Arc<dyn AckTimingObserver>,
) -> SyncAckObservationScope {
    let previous = SYNC_ACK_OBSERVER.with(|current| current.replace(Some(observer)));
    SyncAckObservationScope {
        previous,
        _calling_thread: PhantomData,
    }
}

#[must_use]
pub fn capture_sync_ack_observation() -> Option<Arc<dyn AckTimingObserver>> {
    SYNC_ACK_OBSERVER.with(|current| current.borrow().clone())
}

pub struct SyncAckObservationScope {
    previous: Option<Arc<dyn AckTimingObserver>>,
    _calling_thread: PhantomData<Rc<()>>,
}

impl Drop for SyncAckObservationScope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        SYNC_ACK_OBSERVER.with(|current| {
            current.replace(previous);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Observer(AtomicUsize);
    impl AckTimingObserver for Observer {
        fn record(&self, _: AckTimingEvent) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[test]
    fn sync_ack_observation_scope_restores_and_captured_owner_survives_scope() {
        assert!(capture_sync_ack_observation().is_none());
        let first = Arc::new(Observer(AtomicUsize::new(0)));
        let first_erased: Arc<dyn AckTimingObserver> = first.clone();
        let captured;
        {
            let _outer = enter_sync_ack_observation(first_erased.clone());
            captured = capture_sync_ack_observation().unwrap();
            let second: Arc<dyn AckTimingObserver> = Arc::new(Observer(AtomicUsize::new(0)));
            {
                let _inner = enter_sync_ack_observation(second.clone());
                assert!(Arc::ptr_eq(
                    &capture_sync_ack_observation().unwrap(),
                    &second
                ));
            }
            assert!(Arc::ptr_eq(
                &capture_sync_ack_observation().unwrap(),
                &first_erased
            ));
        }
        assert!(capture_sync_ack_observation().is_none());
        captured.record(AckTimingEvent::Started { at: Instant::now() });
        assert_eq!(first.0.load(Ordering::Relaxed), 1);
    }
}
