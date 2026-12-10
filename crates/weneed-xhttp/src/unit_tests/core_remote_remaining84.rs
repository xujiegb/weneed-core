// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exact original registry-read provenance and finite fatal-peer accounting.
use crate::core_h2_remote54::{LocalFaultIo, OwnedFaultProof, Request};
use crate::h2_legacy_reset_test_proof::{LegacyResetIo, PeerResetProof};
use std::{
    collections::BTreeMap,
    io,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU8, AtomicU64, Ordering},
    },
    time::Instant,
};
pub fn identity() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Closed {
    pub registry: u64,
    pub at: Instant,
    pub source: Option<OwnedFaultProof>,
    pub peer_source: Option<PeerResetProof>,
}
impl Closed {
    fn source_is_known(&self) -> bool {
        match (&self.source, &self.peer_source) {
            (Some(source), None) => source.recorded() && source.observed_at <= self.at,
            (None, Some(source)) => source.event.peer_cancel() && source.event.at <= self.at,
            _ => false,
        }
    }
}
type PeerCloseContext = Option<(usize, Option<PeerResetProof>)>;
thread_local! {
    static PEER_CLOSE: std::cell::RefCell<PeerCloseContext> = const { std::cell::RefCell::new(None) };
}
struct RestorePeerClose(PeerCloseContext);
impl Drop for RestorePeerClose {
    fn drop(&mut self) {
        PEER_CLOSE.with(|slot| *slot.borrow_mut() = self.0.take());
    }
}
// Only original selected-request failure and observed-cancel branches install
// this synchronous context. Unknown explicitly masks a surrounding peer cause.
pub fn with_peer_close<T>(control: usize, proof: Option<PeerResetProof>, action: impl FnOnce() -> T) -> T {
    let previous = PEER_CLOSE.with(|slot| slot.replace(Some((control, proof))));
    let _restore = RestorePeerClose(previous);
    action()
}
#[must_use]
pub fn current_peer_close(control: usize) -> Option<PeerResetProof> {
    PEER_CLOSE.with(|slot| slot.borrow().as_ref().filter(|(id, _)| *id == control).and_then(|(_, proof)| proof.clone()))
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadZero {
    pub reader: u64,
    pub application: u64,
    pub registry: u64,
    pub sequence: u64,
    pub offered: usize,
    pub at: Instant,
    pub closed: Closed,
}
#[derive(Debug)]
pub struct ReaderTrace {
    reader: u64,
    registry: u64,
    state: Mutex<ReadState>,
}
#[derive(Debug, Default)]
struct ReadState {
    application: Option<u64>,
    sequence: u64,
    last_zero: Option<ReadZero>,
}
impl ReaderTrace {
    #[must_use]
    pub fn new(registry: u64) -> Arc<Self> {
        Arc::new(Self {
            reader: identity(),
            registry,
            state: Mutex::default(),
        })
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn bind_application(&self) {
        let mut s = self.state.lock().unwrap();
        assert!(
            s.application.replace(identity()).is_none(),
            "unified reader bound to a second application"
        );
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn observed(
        &self,
        offered: usize,
        result: &io::Result<usize>,
        closed: Option<Closed>,
    ) {
        if offered == 0 {
            return;
        }
        let mut s = self.state.lock().unwrap();
        s.sequence += 1;
        s.last_zero = None;
        if matches!(result, Ok(0))
            && let (Some(closed), Some(application)) = (closed, s.application)
            && closed.registry == self.registry
        {
            s.last_zero = Some(ReadZero {
                reader: self.reader,
                application,
                registry: self.registry,
                sequence: s.sequence,
                offered,
                at: Instant::now(),
                closed,
            });
        }
    }
}
#[derive(Clone, Debug)]
pub struct RegistryEofIo {
    trace: Arc<ReaderTrace>,
    pub fact: ReadZero,
    pub at: Instant,
    pub message: String,
}
impl PartialEq for RegistryEofIo {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.trace, &other.trace)
            && self.fact == other.fact
            && self.at == other.at
            && self.message == other.message
    }
}
impl Eq for RegistryEofIo {}
impl std::fmt::Display for RegistryEofIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl std::error::Error for RegistryEofIo {}
impl ReaderTrace {
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn last_zero(&self) -> Option<ReadZero> {
        self.state.lock().unwrap().last_zero.clone()
    }
}
impl RegistryEofIo {
    pub fn new(trace: Arc<ReaderTrace>, fact: ReadZero, at: Instant, message: String) -> Self {
        Self { trace, fact, at, message }
    }
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn valid(&self) -> bool {
        let s = self.trace.state.lock().unwrap();
        s.last_zero.as_ref() == Some(&self.fact)
            && s.application == Some(self.fact.application)
            && self.fact.reader == self.trace.reader
            && self.fact.registry == self.trace.registry
            && self.fact.offered > 0
            && self.fact.closed.at <= self.fact.at
            && self.fact.at <= self.at
            && self.fact.closed.source_is_known()
    }
}

#[derive(Clone, Debug)]
pub enum PreservedIo {
    Local(LocalFaultIo),
    Peer(LegacyResetIo),
}
impl PreservedIo {
    #[must_use]
    pub fn from_error(error: &io::Error) -> Option<Self> {
        let source = error.get_ref()?;
        if let Some(p) = source.downcast_ref::<LocalFaultIo>() {
            return Some(Self::Local(p.clone()));
        }
        source
            .downcast_ref::<LegacyResetIo>()
            .map(|p| Self::Peer(p.clone()))
    }
    #[must_use]
    pub fn rebuild(&self, kind: io::ErrorKind) -> io::Error {
        match self {
            Self::Local(p) => io::Error::new(kind, p.clone()),
            Self::Peer(p) => io::Error::new(kind, p.clone()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Fatal {
    pub script: String,
    pub request: crate::h2_legacy_reset_test_proof::RequestIdentity,
    pub actor_identity: usize,
    pub send_end_returned: Instant,
    pub end_result: Result<(), crate::core_h2_remote54::H2ErrorFact>,
    pub abort_invoked: Instant,
    pub abort_returned: Option<Instant>,
    pub abort_flags: u8,
    pub abort_mask: u8,
    pub actor_observed: Option<Instant>,
    pub termination: Option<crate::ReliableDownlinkServerTermination>,
    pub registry_closed: Option<Instant>,
    pub removed: Option<bool>,
    pub same_generation_absent: bool,
}
struct FatalOwner {
    counter: Arc<AtomicU8>,
    fact: Fatal,
}
fn fatals() -> &'static Mutex<BTreeMap<usize, FatalOwner>> {
    static TABLE: OnceLock<Mutex<BTreeMap<usize, FatalOwner>>> = OnceLock::new();
    TABLE.get_or_init(Mutex::default)
}
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn fatal_begin(
    counter: Arc<AtomicU8>,
    request: &Request,
    mask: u8,
    end_result: Result<(), crate::core_h2_remote54::H2ErrorFact>,
    send_end_returned: Instant,
) {
    let id = Arc::as_ptr(&counter) as usize;
    let mut table = fatals().lock().unwrap();
    assert!(
        table.len() < 16 && !table.contains_key(&id),
        "duplicate fatal actor source"
    );
    let script = request.script.test_path84().to_owned();
    let at = Instant::now();
    table.insert(
        id,
        FatalOwner {
            counter,
            fact: Fatal {
                script,
                request: request.identity.clone(),
                actor_identity: id,
                send_end_returned,
                end_result,
                abort_invoked: at,
                abort_returned: None,
                abort_flags: 0,
                abort_mask: mask,
                actor_observed: None,
                termination: None,
                registry_closed: None,
                removed: None,
                same_generation_absent: false,
            },
        },
    );
}
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn fatal_returned(counter: &Arc<AtomicU8>) {
    if let Some(owner) = fatals()
        .lock()
        .unwrap()
        .get_mut(&(Arc::as_ptr(counter) as usize))
    {
        owner.fact.abort_flags = counter.load(Ordering::Acquire);
        owner.fact.abort_returned = Some(Instant::now());
    }
}
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn fatal_terminated(
    counter: &Arc<AtomicU8>,
    termination: Option<crate::ReliableDownlinkServerTermination>,
) {
    if let Some(owner) = fatals()
        .lock()
        .unwrap()
        .get_mut(&(Arc::as_ptr(counter) as usize))
    {
        owner.fact.termination = termination;
        owner.fact.actor_observed = Some(Instant::now());
    }
}
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn fatal_registry_closed(
    counter: &Arc<AtomicU8>,
    removed: bool,
    same_generation_absent: bool,
) {
    if let Some(owner) = fatals()
        .lock()
        .unwrap()
        .get_mut(&(Arc::as_ptr(counter) as usize))
    {
        owner.fact.registry_closed = Some(Instant::now());
        owner.fact.removed = Some(removed);
        owner.fact.same_generation_absent = same_generation_absent;
    }
}
#[must_use]
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn take_fatals(script: &str) -> Vec<Fatal> {
    let mut table = fatals().lock().unwrap();
    let ids = table
        .iter()
        .filter(|(_, o)| o.fact.script == script)
        .map(|(id, _)| *id)
        .collect::<Vec<_>>();
    ids.into_iter()
        .map(|id| {
            let owner = table.remove(&id).unwrap();
            assert_eq!(Arc::as_ptr(&owner.counter) as usize, id);
            assert_eq!(owner.fact.actor_identity, id, "fatal fact must retain its original actor");
            owner.fact
        })
        .collect()
}
