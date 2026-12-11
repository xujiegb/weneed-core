// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded test-only facts from ORIGINAL response futures, body APIs and their
//! original consumers. No error is constructed or reclassified here.
use super::commands_streaming::StreamingBodyControl;
#[cfg(test)]
use super::receipts_registry::ParentCompletion;
use super::{Arc, AtomicU64, H2RequestJoinReceipt, Instant, Ordering, io};
use crate::h2_legacy_reset_test_proof::ErrorFlags;

static NEXT_PARENT: AtomicU64 = AtomicU64::new(1);
static NEXT_RECEIPT: AtomicU64 = AtomicU64::new(1);
pub struct TestParentSerial(pub u64);
impl Default for TestParentSerial {
    fn default() -> Self {
        Self(NEXT_PARENT.fetch_add(1, Ordering::Relaxed))
    }
}
#[derive(Clone)]
pub struct H2ResponseFailureFact {
    pub at: Instant,
    /// Existing allocation identities, meaningful only while the receipt is held.
    pub parent_identity: usize,
    pub receipt_identity: usize,
    /// Process-local serials remain unambiguous after those allocations drop.
    pub parent_serial: u64,
    pub receipt_serial: u64,
    /// Actual `ParentCancellation` counter owner; zero is a valid registry ID.
    pub control_owner_id: u64,
    pub stream_id: u32,
    pub response_path: &'static str,
    pub phase: &'static str,
    pub reason: Option<h2::Reason>,
    pub reason_code: Option<u32>,
    flags: ErrorFlags,
    pub io_kind: Option<io::ErrorKind>,
    pub discarding_payload: bool,
    pub original_debug: String,
}

impl H2ResponseFailureFact {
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

impl std::fmt::Debug for H2ResponseFailureFact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2ResponseFailureFact")
            .field("at", &self.at)
            .field("parent_identity", &self.parent_identity)
            .field("receipt_identity", &self.receipt_identity)
            .field("parent_serial", &self.parent_serial)
            .field("receipt_serial", &self.receipt_serial)
            .field("control_owner_id", &self.control_owner_id)
            .field("stream_id", &self.stream_id)
            .field("response_path", &self.response_path)
            .field("phase", &self.phase)
            .field("reason", &self.reason)
            .field("reason_code", &self.reason_code)
            .field("remote", &self.flags.remote())
            .field("reset", &self.reset())
            .field("io", &self.io())
            .field("goaway", &self.goaway())
            .field("library", &self.library())
            .field("io_kind", &self.io_kind)
            .field("discarding_payload", &self.discarding_payload)
            .field("original_debug", &self.original_debug)
            .finish()
    }
}
#[derive(Clone)]
pub struct H2ResponseTrailerFact {
    pub at: Instant,
    pub receipt_serial: u64,
    pub parent_serial: u64,
    pub stream_id: u32,
    pub response_path: &'static str,
    pub present: bool,
    pub fields: usize,
    pub c55_proof: bool,
}

impl std::fmt::Debug for H2ResponseTrailerFact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2ResponseTrailerFact")
            .field("at", &self.at)
            .field("receipt_serial", &self.receipt_serial)
            .field("parent_serial", &self.parent_serial)
            .field("stream_id", &self.stream_id)
            .field("response_path", &self.response_path)
            .field("present", &self.present)
            .field("fields", &self.fields)
            .field("c55_proof", &self.c55_proof)
            .finish()
    }
}
#[derive(Default)]
pub struct TestResponseFacts {
    observe_trailers: bool,
    trailer_preserved_complete: bool,
    pub failures: Vec<H2ResponseFailureFact>,
    pub trailers: Vec<H2ResponseTrailerFact>,
    pub overflow: bool,
}
impl H2RequestJoinReceipt {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn test_enable_trailer_observation(
        &self,
        gate: &crate::xhttp_h2_connection::protocol_probe::Gate,
    ) -> io::Result<()> {
        if !matches!(
            gate.kind(),
            crate::xhttp_h2_connection::protocol_probe::Kind::GoodTrailers
                | crate::xhttp_h2_connection::protocol_probe::Kind::BadTrailers
        ) {
            return Err(io::Error::other(
                "only the registered trailer-source fixtures can arm trailer API observation",
            ));
        }
        self.0.test_response_facts.lock().unwrap().observe_trailers = true;
        Ok(())
    }
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn test_trailer_preserved_complete(&self) -> bool {
        self.0
            .test_response_facts
            .lock()
            .unwrap()
            .trailer_preserved_complete
    }

    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn test_failures(&self) -> Vec<H2ResponseFailureFact> {
        self.0.test_response_facts.lock().unwrap().failures.clone()
    }
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn test_failures_overflow(&self) -> bool {
        self.0.test_response_facts.lock().unwrap().overflow
    }
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn test_trailers(&self) -> Vec<H2ResponseTrailerFact> {
        self.0.test_response_facts.lock().unwrap().trailers.clone()
    }
    pub fn test_receipt_serial() -> u64 {
        NEXT_RECEIPT.fetch_add(1, Ordering::Relaxed)
    }
}
#[derive(Clone)]
pub struct TestResponseProbe {
    receipt: H2RequestJoinReceipt,
    path: &'static str,
    stream: u32,
    control_owner_id: u64,
}
impl TestResponseProbe {
    pub fn new(
        receipt: H2RequestJoinReceipt,
        path: &'static str,
        stream: u32,
        control_owner_id: u64,
    ) -> Self {
        Self {
            receipt,
            path,
            stream,
            control_owner_id,
        }
    }
    pub fn failure(&self, phase: &'static str, error: &h2::Error, discarding_payload: bool) {
        let mut debug = format!("{error:?}").replace(['|', '\r', '\n'], "_");
        let mut end = debug.len().min(512);
        while !debug.is_char_boundary(end) {
            end -= 1;
        }
        debug.truncate(end);
        let fact = H2ResponseFailureFact {
            at: Instant::now(),
            parent_identity: Arc::as_ptr(&self.receipt.0.parent) as usize,
            receipt_identity: Arc::as_ptr(&self.receipt.0) as usize,
            parent_serial: self.receipt.0.parent.test_identity.0,
            receipt_serial: self.receipt.0.test_receipt_serial,
            control_owner_id: self.control_owner_id,
            stream_id: self.stream,
            response_path: self.path,
            phase,
            reason: error.reason(),
            reason_code: error.reason().map(u32::from),
            flags: ErrorFlags::capture(error),
            io_kind: error.get_io().map(io::Error::kind),
            discarding_payload,
            original_debug: debug,
        };
        let mut state = self.receipt.0.test_response_facts.lock().unwrap();
        if state.failures.len() == 16 {
            state.overflow = true;
        } else {
            state.failures.push(fact);
        }
    }
    pub fn trailers(&self, trailers: Option<&http::HeaderMap>) {
        let fact = H2ResponseTrailerFact {
            at: Instant::now(),
            receipt_serial: self.receipt.0.test_receipt_serial,
            parent_serial: self.receipt.0.parent.test_identity.0,
            stream_id: self.stream,
            response_path: self.path,
            present: trailers.is_some(),
            fields: trailers.map_or(0, http::HeaderMap::len),
            c55_proof: trailers
                .and_then(|map| map.get("x-c55-proof"))
                .is_some_and(|value| value == "actual-trailer"),
        };
        let mut state = self.receipt.0.test_response_facts.lock().unwrap();
        if state.trailers.len() == 2 {
            state.overflow = true;
        } else {
            state.trailers.push(fact);
        }
    }
}

#[test]
fn typed_failure_metadata_is_bounded_and_keeps_original_classification() {
    // Synthetic error validates only the bounded observer. Real peer/h2
    // qualification is deliberately separate from this local structure test.
    let parent = Arc::new(ParentCompletion::default());
    let receipt = H2RequestJoinReceipt::new(parent);
    let probe = TestResponseProbe::new(receipt.clone(), "streaming_upload", 3, 0);
    let original = h2::Error::from(h2::Reason::CANCEL);
    for _ in 0..17 {
        probe.failure("body", &original, false);
    }
    let facts = receipt.test_failures();
    assert_eq!(facts.len(), 16);
    assert!(receipt.test_failures_overflow());
    for fact in facts {
        assert_eq!(fact.reason, original.reason());
        assert_eq!(fact.reason_code, original.reason().map(u32::from));
        assert_eq!(fact.remote(), original.is_remote());
        assert_eq!(fact.reset(), original.is_reset());
        assert_eq!(fact.io(), original.is_io());
        assert_eq!(fact.goaway(), original.is_go_away());
        assert_eq!(fact.library(), original.is_library());
        assert_eq!(fact.stream_id, 3);
        assert_eq!(fact.control_owner_id, 0);
        assert_eq!(fact.receipt_identity, Arc::as_ptr(&receipt.0) as usize);
        assert_eq!(
            fact.parent_identity,
            Arc::as_ptr(&receipt.0.parent) as usize
        );
        assert!(fact.original_debug.len() <= 512);
    }
}

#[test]
fn receipt_serials_and_sources_do_not_alias_sibling_streams() {
    let parent = Arc::new(ParentCompletion::default());
    let a = H2RequestJoinReceipt::new(parent.clone());
    let b = H2RequestJoinReceipt::new(parent);
    let error = h2::Error::from(h2::Reason::INTERNAL_ERROR);
    TestResponseProbe::new(a.clone(), "streaming_request", 1, 7).failure("headers", &error, false);
    TestResponseProbe::new(b.clone(), "streaming_upload", 3, 7).failure("consumer", &error, true);
    let af = a.test_failures().pop().unwrap();
    let bf = b.test_failures().pop().unwrap();
    assert_eq!(af.parent_serial, bf.parent_serial);
    assert_ne!(af.receipt_serial, bf.receipt_serial);
    assert_eq!((af.stream_id, af.phase), (1, "headers"));
    assert_eq!((bf.stream_id, bf.phase), (3, "consumer"));
    assert!(bf.discarding_payload);
    assert!(a.test_trailers().is_empty());
    assert!(b.test_trailers().is_empty());
}
impl StreamingBodyControl {
    pub fn test_trailer_observation_enabled(&self) -> bool {
        self.test_response_probe
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|probe| {
                probe
                    .receipt
                    .0
                    .test_response_facts
                    .lock()
                    .unwrap()
                    .observe_trailers
            })
    }
    pub fn test_note_trailer_preserved(&self) {
        if let Some(probe) = self.test_response_probe.lock().unwrap().as_ref() {
            let mut state = probe.receipt.0.test_response_facts.lock().unwrap();
            if state.trailer_preserved_complete {
                state.overflow = true;
            }
            state.trailer_preserved_complete = true;
        }
    }

    pub fn test_failure(&self, phase: &'static str, error: &h2::Error) {
        if let Some(probe) = self.test_response_probe.lock().unwrap().as_ref() {
            probe.failure(phase, error, self.discard_payload.load(Ordering::Acquire));
        }
    }
    pub fn test_trailers(&self, trailers: Option<&http::HeaderMap>) {
        if let Some(probe) = self.test_response_probe.lock().unwrap().as_ref() {
            probe.trailers(trailers);
        }
    }
}
