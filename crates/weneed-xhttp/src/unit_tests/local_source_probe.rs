// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Separate local-injected-fault provenance. Never a peer-CANCEL proof.
use super::{Arc, RequestIdentity, Instant, io, Mutex, AtomicBool, Ordering};
#[cfg(test)]
use super::{CoReady, Fault, Plan, Registration, Role};
use std::cell::RefCell;
use crate::h2_legacy_reset_test_proof::{ErrorFlags, FirstObservation};
#[derive(Clone, Eq, PartialEq)]
pub struct H2ErrorFact {
    pub reason: Option<h2::Reason>,
    flags: ErrorFlags,
    pub detail: String,
    pub truncated: bool,
}
impl H2ErrorFact {
    pub fn capture(error: &h2::Error) -> Self {
        let detail = format!("{error:?}");
        Self {
            reason: error.reason(),
            flags: ErrorFlags::capture(error),
            truncated: detail.chars().count() > 512,
            detail: detail.chars().take(512).collect(),
        }
    }
}
impl H2ErrorFact {
    #[must_use]
    pub const fn remote(&self) -> bool { self.flags.remote() }
    #[must_use]
    pub const fn reset(&self) -> bool { self.flags.reset() }
    #[must_use]
    pub const fn io(&self) -> bool { self.flags.io() }
    #[must_use]
    pub const fn goaway(&self) -> bool { self.flags.go_away() }
    #[must_use]
    pub const fn library(&self) -> bool { self.flags.library() }
}

impl std::fmt::Debug for H2ErrorFact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2ErrorFact")
            .field("reason", &self.reason)
            .field("remote", &self.flags.remote())
            .field("reset", &self.reset())
            .field("io", &self.io())
            .field("goaway", &self.goaway())
            .field("library", &self.library())
            .field("detail", &self.detail)
            .field("truncated", &self.truncated)
            .finish()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OriginalResult {
    HeaderSendError(H2ErrorFact),
    PollResetReason(h2::Reason),
    PhysicalH2Error {
        operation: &'static str,
        error: H2ErrorFact,
    },
}
#[derive(Clone, Eq, PartialEq)]
pub struct OwnedFaultProof(Arc<OwnedFaultData>);

#[derive(Debug, Eq, PartialEq)]
pub struct OwnedFaultData {
    pub script_path: String,
    pub request: RequestIdentity,
    pub injected_at: Instant,
    pub observed_at: Instant,
    pub result: OriginalResult,
}
impl std::ops::Deref for OwnedFaultProof {
    type Target = OwnedFaultData;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::fmt::Debug for OwnedFaultProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedFaultProof")
            .field("script_path", &self.script_path)
            .field("request", &self.request)
            .field("injected_at", &self.injected_at)
            .field("observed_at", &self.observed_at)
            .field("result", &self.result)
            .finish()
    }
}
impl OwnedFaultProof {
    pub(super) fn new(
        script_path: String,
        request: RequestIdentity,
        injected_at: Instant,
        observed_at: Instant,
        result: OriginalResult,
    ) -> Self {
        // Immutable evidence is shared across its original observation sites.
        // Value equality and the original diagnostic field names stay intact.
        Self(Arc::new(OwnedFaultData {
            script_path,
            request,
            injected_at,
            observed_at,
            result,
        }))
    }

    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn recorded(&self) -> bool {
        super::for_path(&self.script_path)
            .is_some_and(|script| script.owned_sources.lock().unwrap().contains(self))
    }
}
thread_local! {static CANCEL_CAUSE:RefCell<Option<(usize,OwnedFaultProof)>>=const {RefCell::new(None)};}
struct Restore(Option<(usize, OwnedFaultProof)>);
impl Drop for Restore {
    fn drop(&mut self) {
        let previous = self.0.take();
        CANCEL_CAUSE.with(|slot| {
            *slot.borrow_mut() = previous;
        });
    }
}
pub fn with_local_cancel<T>(
    control: usize,
    proof: Option<OwnedFaultProof>,
    action: impl FnOnce() -> T,
) -> T {
    let Some(proof) = proof else {
        return action();
    };
    let previous = CANCEL_CAUSE.with(|slot| slot.replace(Some((control, proof))));
    let _restore = Restore(previous);
    action()
}
#[must_use]
pub fn current_cancel(control: usize) -> Option<OwnedFaultProof> {
    CANCEL_CAUSE.with(|slot| {
        slot.borrow()
            .as_ref()
            .filter(|(owner, _)| *owner == control)
            .map(|(_, proof)| proof.clone())
    })
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalFaultIo {
    pub proof: OwnedFaultProof,
    pub kind: io::ErrorKind,
    pub site: &'static str,
    pub message: String,
    pub at: Instant,
}
impl std::fmt::Display for LocalFaultIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for LocalFaultIo {}
#[must_use]
pub fn bind_io(
    kind: io::ErrorKind,
    message: &str,
    site: &'static str,
    proof: Option<OwnedFaultProof>,
) -> io::Error {
    match proof {
        Some(proof) => io::Error::new(
            kind,
            LocalFaultIo {
                proof,
                kind,
                site,
                message: message.to_string(),
                at: Instant::now(),
            },
        ),
        None => io::Error::new(kind, message.to_string()),
    }
}

#[derive(Default)]
pub struct UploadClose {
    source: Mutex<FirstObservation<OwnedFaultProof>>,
    dropped: AtomicBool,
}
impl UploadClose {
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn prepare(&self, proof: Option<OwnedFaultProof>) {
        let mut source = self.source.lock().unwrap();
        if source.is_unobserved() {
            *source = FirstObservation::Observed(proof);
        }
    }
    pub fn drop_sender(&self) {
        self.prepare(None);
        self.dropped.store(true, Ordering::Release);
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn proof(&self) -> Option<OwnedFaultProof> {
        if !self.dropped.load(Ordering::Acquire) {
            return None;
        }
        self.source.lock().unwrap().value().cloned()
    }
}

#[cfg(test)]
mod controls {
    use super::*;
    fn synthetic(registration: &Registration) -> OwnedFaultProof {
        let trace = crate::h2_legacy_reset_test_proof::ConnectionTrace::new();
        registration
            .script
            .owned(
                trace.request(1, "POST").snapshot().identity,
                Instant::now(),
                OriginalResult::PollResetReason(h2::Reason::INTERNAL_ERROR),
            )
            .unwrap()
    }
    #[test]
    fn owned_source_first_unknown_and_overlap_never_become_known() {
        use crate::h2_legacy_reset_test_proof::FirstCancellation;
        let registration = Registration::new(Plan {
            mode: "stream-one",
            role: Role::OnePost,
            fault: Fault::AfterPrefixRst,
            co_ready: CoReady::None,
        });
        let proof = synthetic(&registration);
        let first = FirstCancellation::default();
        let owner = first.begin(None);
        first.end(owner);
        let later = first.begin_owned(proof.clone());
        first.end(later);
        assert!(first.owned_at_cancelled_branch().is_none());
        assert!(first.at_cancelled_branch().is_none());
        let overlap = FirstCancellation::default();
        let outer = overlap.begin_owned(proof.clone());
        let inner = overlap.begin(None);
        overlap.end(inner);
        overlap.end(outer);
        assert!(overlap.owned_at_cancelled_branch().is_none());
        let known = FirstCancellation::default();
        let first = known.begin_owned(proof.clone());
        known.end(first);
        assert_eq!(known.owned_at_cancelled_branch(), Some(proof));
        assert!(known.at_cancelled_branch().is_none());
    }
    #[test]
    fn owned_cancel_context_is_tagged_and_restored_after_reentrant_panic() {
        let registration = Registration::new(Plan {
            mode: "stream-one",
            role: Role::OnePost,
            fault: Fault::AfterPrefixRst,
            co_ready: CoReady::None,
        });
        let proof = synthetic(&registration);
        with_local_cancel(11, Some(proof.clone()), || {
            assert_eq!(current_cancel(11), Some(proof.clone()));
            assert!(current_cancel(12).is_none());
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                with_local_cancel(12, Some(proof.clone()), || {
                    assert!(current_cancel(11).is_none());
                    panic!("controlled restoration")
                })
            }));
            assert!(result.is_err());
            assert_eq!(current_cancel(11), Some(proof.clone()));
        });
        assert!(current_cancel(11).is_none());
    }
    #[test]
    fn upload_owner_drop_preserves_unknown_and_never_reports_before_drop() {
        let registration = Registration::new(Plan {
            mode: "stream-one",
            role: Role::OnePost,
            fault: Fault::BeforeHeadersRst,
            co_ready: CoReady::None,
        });
        let proof = synthetic(&registration);
        let unknown = UploadClose::default();
        unknown.drop_sender();
        unknown.prepare(Some(proof.clone()));
        assert!(unknown.proof().is_none());
        let known = UploadClose::default();
        known.prepare(Some(proof.clone()));
        assert!(known.proof().is_none());
        known.drop_sender();
        assert_eq!(known.proof(), Some(proof));
    }
}
