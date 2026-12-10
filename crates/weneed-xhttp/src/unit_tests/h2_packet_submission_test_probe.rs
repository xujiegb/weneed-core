// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded facts for one registered Native packet with an explicit finite fault scenario.
//! Observes the original retry machine; Conflict changes one test-only DATA copy.
//! Never constructs a second request, calls the retry machine, or releases a target.
use crate::h2_legacy_reset_test_proof::{CompletionKind, RequestTrace, TcpTuple};
use crate::xhttp_h2_parent::H2RequestJoinOutcome;
use crate::xhttp_packet_request::{PacketHttpRequest, PacketRequestMutation, PacketRequestPlan};
use crate::xhttp_packet_up::{PacketHttpAck, PacketHttpAttemptOutcome};
use crate::{PacketAdmissionRejection, PacketUpServerError};
use std::io;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use weneed_transport_core::{
    AmbiguousPacketFailure, PacketDelivery, PacketDeliveryMode, PacketInboxError, PacketParent,
    PacketRetryCause, PacketSendError, PacketTerminalFailure, PacketUpAccept, packet_payload_digest,
};

#[path = "h2_packet_submission_unknown_probe.rs"]
mod unknown;
pub use unknown::{UnknownSnapshot, unknown_close_accepted};

const MAX_EVENTS: usize = 64;
const MAX_REGISTRATIONS: usize = 8;
static ACTIVE: OnceLock<Mutex<Vec<Weak<Script>>>> = OnceLock::new();
fn registry() -> &'static Mutex<Vec<Weak<Script>>> {
    ACTIVE.get_or_init(Mutex::default)
}
fn check(ok: bool, detail: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(detail))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scenario {
    Duplicate,
    FreshPreflight,
    Conflict,
    UnknownAckCancel,
}

pub struct Registration {
    pub script: Arc<Script>,
}
impl Registration {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn new(protocol: &str, payload: &[u8]) -> io::Result<Self> {
        Self::with_scenario(protocol, payload, Scenario::Duplicate)
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn fresh_preflight(protocol: &str, payload: &[u8]) -> io::Result<Self> {
        Self::with_scenario(protocol, payload, Scenario::FreshPreflight)
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn conflict(protocol: &str, payload: &[u8]) -> io::Result<Self> {
        Self::with_scenario(protocol, payload, Scenario::Conflict)
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn unknown_ack_cancel(protocol: &str, payload: &[u8]) -> io::Result<Self> {
        Self::with_scenario(protocol, payload, Scenario::UnknownAckCancel)
    }
    fn with_scenario(protocol: &str, payload: &[u8], scenario: Scenario) -> io::Result<Self> {
        check(
            !protocol.is_empty() && protocol.len() <= 256 && matches!(payload.len(), 1 | 64),
            "bounded R09 registration required",
        )?;
        let mut active = registry().lock().unwrap();
        active.retain(|entry| entry.strong_count() > 0);
        check(
            active.len() < MAX_REGISTRATIONS
                && !active
                    .iter()
                    .filter_map(Weak::upgrade)
                    .any(|entry| entry.protocol == protocol),
            "R09 registration capacity/identity conflict",
        )?;
        let script = Arc::new(Script {
            scenario,
            protocol: protocol.to_owned(),
            digest: packet_payload_digest(payload),
            payload_len: payload.len(),
            state: Mutex::new(State::default()),
        });
        active.push(Arc::downgrade(&script));
        Ok(Self { script })
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        let identity = Arc::downgrade(&self.script);
        registry()
            .lock()
            .unwrap()
            .retain(|entry| !Weak::ptr_eq(entry, &identity) && entry.strong_count() > 0);
    }
}
#[derive(Debug)]
pub struct Script {
    scenario: Scenario,
    protocol: String,
    digest: [u8; 32],
    payload_len: usize,
    state: Mutex<State>,
}
#[derive(Debug, Default)]
struct State {
    invalid: bool,
    sequence: Option<u64>,
    plan: Option<Weak<PacketRequestPlan>>,
    payload: Option<Weak<[u8]>>,
    attempts: Vec<AttemptFacts>,
    servers: Vec<ServerFacts>,
    events: Vec<Event>,
    resets: usize,
    wire_change: Option<WireChange>,
    unknown: unknown::UnknownState,
}
#[derive(Clone, Debug)]
pub struct Event {
    pub ordinal: usize,
    pub at: Instant,
    pub attempt: usize,
    pub stage: &'static str,
}
impl State {
    fn event(&mut self, attempt: usize, stage: &'static str) {
        if self.events.len() == MAX_EVENTS {
            self.invalid = true;
            return;
        }
        self.events.push(Event {
            ordinal: self.events.len() + 1,
            at: Instant::now(),
            attempt,
            stage,
        });
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamFact {
    pub owner: u64,
    pub connection: u64,
    pub stream: u32,
    pub tcp: Option<TcpTuple>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AckFact {
    Missing,
    Value(Vec<u8>),
    Multiple,
}
impl AckFact {
    fn capture(ack: &PacketHttpAck) -> Self {
        match ack {
            PacketHttpAck::Missing => Self::Missing,
            PacketHttpAck::Multiple => Self::Multiple,
            PacketHttpAck::Value(bytes) => Self::Value(bytes.iter().copied().take(32).collect()),
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportErrorFact {
    pub io: bool,
    pub goaway: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ErrorFact {
    pub stage: &'static str,
    pub remote: bool,
    pub reset: bool,
    pub transport: TransportErrorFact,
    pub reason: Option<h2::Reason>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StageParentFact {
    pub owner: u64,
    pub connection: u64,
    pub tcp: Option<TcpTuple>,
}
#[derive(Clone, Debug)]
pub struct CapacityFact {
    pub max_capacity: usize,
    pub before: usize,
    pub claimed: usize,
    pub held_capacity: usize,
    pub original_reserve_full: bool,
    pub closed_at_failure: bool,
    pub released: Option<usize>,
    pub capacity_after_release: Option<usize>,
}
#[derive(Clone, Copy, Debug)]
enum EnqueueObservation {
    Absent,
    Invoked,
    ReturnedBeforeInvocation,
    Complete,
}
impl EnqueueObservation {
    fn started(self) -> bool {
        matches!(self, Self::Invoked | Self::Complete)
    }
    fn returned(self) -> bool {
        matches!(self, Self::ReturnedBeforeInvocation | Self::Complete)
    }
    fn record_start(&mut self) -> bool {
        let first = !self.started();
        *self = if self.returned() { Self::Complete } else { Self::Invoked };
        first
    }
    fn record_return(&mut self) -> bool {
        let first = !self.returned();
        *self = if self.started() { Self::Complete } else { Self::ReturnedBeforeInvocation };
        first
    }
}

#[derive(Clone)]
pub struct AttemptFacts {
    pub attempt: u8,
    pub parent: PacketParent,
    pub stage_ok: Option<bool>,
    pub stage_parent: Option<StageParentFact>,
    pub capacity: Option<CapacityFact>,
    pub receipt_created: bool,
    pub preflight_unavailable: bool,
    pub commit: Option<(bool, bool)>,
    enqueue: EnqueueObservation,
    pub stream: Option<StreamFact>,
    pub error: Option<ErrorFact>,
    pub response: Option<(u16, AckFact)>,
    pub ambiguous: Option<AmbiguousPacketFailure>,
    pub retry: Option<(PacketRetryCause, Duration)>,
    pub delivered: Option<PacketDelivery>,
    pub joined: Option<H2RequestJoinOutcome>,
    pub failed: Option<PacketSendError>,
    pub terminal: Option<PacketTerminalFailure>,
}
impl AttemptFacts {
    #[must_use]
    pub fn enqueue_started(&self) -> bool { self.enqueue.started() }
    #[must_use]
    pub fn enqueue_returned(&self) -> bool { self.enqueue.returned() }
}
impl std::fmt::Debug for AttemptFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttemptFacts")
            .field("attempt", &self.attempt)
            .field("parent", &self.parent)
            .field("stage_ok", &self.stage_ok)
            .field("stage_parent", &self.stage_parent)
            .field("capacity", &self.capacity)
            .field("receipt_created", &self.receipt_created)
            .field("preflight_unavailable", &self.preflight_unavailable)
            .field("commit", &self.commit)
            .field("enqueue_started", &self.enqueue.started())
            .field("enqueue_returned", &self.enqueue.returned())
            .field("stream", &self.stream)
            .field("error", &self.error)
            .field("response", &self.response)
            .field("ambiguous", &self.ambiguous)
            .field("retry", &self.retry)
            .field("delivered", &self.delivered)
            .field("joined", &self.joined)
            .field("failed", &self.failed)
            .field("terminal", &self.terminal)
            .finish()
    }
}
#[derive(Clone, Copy, Debug)]
pub struct WireChange {
    pub stream: StreamFact,
    pub offset: usize,
    pub original_byte: u8,
    pub wire_byte: u8,
    pub payload_len: usize,
    pub original_digest: [u8; 32],
    pub wire_digest: [u8; 32],
    pub owner_digest_after: [u8; 32],
    pub ready_digest_after: Option<[u8; 32]>,
    pub plan_digest_after: Option<[u8; 32]>,
}
#[derive(Clone)]
pub struct ServerFacts {
    pub attempt: u8,
    pub trace: Option<Arc<RequestTrace>>,
    pub sequence: u64,
    pub digest: [u8; 32],
    pub payload_len: usize,
    pub admission: Option<PacketUpAccept>,
    pub response_status: Option<u16>,
    pub ack: Option<Vec<u8>>,
    pub reset_sent: bool,
    pub ack_submitted: bool,
    pub response_submitted: bool,
    pub rejection: Option<PacketAdmissionRejection>,
}
impl std::fmt::Debug for ServerFacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerFacts")
            .field("attempt", &self.attempt)
            .field("trace", &self.trace.as_deref().map(RequestTrace::snapshot))
            .field("sequence", &self.sequence)
            .field("digest", &self.digest)
            .field("payload_len", &self.payload_len)
            .field("admission", &self.admission)
            .field("response_status", &self.response_status)
            .field("ack", &self.ack)
            .field("reset_sent", &self.reset_sent)
            .field("ack_submitted", &self.ack_submitted)
            .field("response_submitted", &self.response_submitted)
            .field("rejection", &self.rejection)
            .finish()
    }
}
#[derive(Clone, Debug)]
pub struct Snapshot {
    pub scenario: Scenario,
    pub protocol: String,
    pub digest: [u8; 32],
    pub payload_len: usize,
    pub sequence: Option<u64>,
    pub invalid: bool,
    pub resets: usize,
    pub attempts: Vec<AttemptFacts>,
    pub servers: Vec<ServerFacts>,
    pub events: Vec<Event>,
    pub wire_change: Option<WireChange>,
    pub unknown: UnknownSnapshot,
}
impl Script {
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn snapshot(&self) -> Snapshot {
        let s = self.state.lock().unwrap();
        Snapshot {
            scenario: self.scenario,
            protocol: self.protocol.clone(),
            digest: self.digest,
            payload_len: self.payload_len,
            sequence: s.sequence,
            invalid: s.invalid,
            resets: s.resets,
            attempts: s.attempts.clone(),
            servers: s.servers.clone(),
            events: s.events.clone(),
            wire_change: s.wire_change,
            unknown: s.unknown.snapshot(),
        }
    }
}
fn lookup(protocol: &str) -> Option<Arc<Script>> {
    // Unregistered qualification/benchmark processes do not initialize or lock
    // the probe registry on their ordinary packet path.
    ACTIVE
        .get()?
        .lock()
        .unwrap()
        .iter()
        .filter_map(Weak::upgrade)
        .find(|entry| entry.protocol == protocol)
}
fn request_script(request: &PacketHttpRequest) -> Option<Arc<Script>> {
    request.plan().mutations().iter().find_map(|mutation| {
        if let PacketRequestMutation::Session(session) = mutation {
            lookup(session.value())
        } else {
            None
        }
    })
}
#[derive(Clone, Debug)]
pub struct Attempt {
    script: Arc<Script>,
    index: usize,
}
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn begin(request: &PacketHttpRequest, number: u8) -> Option<Attempt> {
    let script = request_script(request)?;
    let mut s = script.state.lock().unwrap();
    let payload = request.payload();
    if request.plan().digest() != &script.digest
        || payload.len() != script.payload_len
        || packet_payload_digest(&payload) != script.digest
        || number == 0
        || number > 2
        || usize::from(number) != s.attempts.len() + 1
    {
        s.invalid = true;
        return None;
    }
    if let Some(sequence) = s.sequence {
        if sequence != request.plan().sequence() {
            s.invalid = true;
        }
        // Existing planner currently reuses both Arc allocations. Record this
        // implementation fact without adding allocation identity to R09's
        // session/sequence/immutable-bytes acceptance contract.
        let same_plan = s
            .plan
            .as_ref()
            .and_then(Weak::upgrade)
            .is_some_and(|old| Arc::ptr_eq(&old, request.plan()));
        let same_payload = s
            .payload
            .as_ref()
            .and_then(Weak::upgrade)
            .is_some_and(|old| Arc::ptr_eq(&old, &payload));
        s.event(
            usize::from(number),
            if same_plan {
                "same_plan_allocation_observed"
            } else {
                "different_plan_allocation_observed"
            },
        );
        s.event(
            usize::from(number),
            if same_payload {
                "same_payload_allocation_observed"
            } else {
                "different_payload_allocation_observed"
            },
        );
    } else {
        s.sequence = Some(request.plan().sequence());
        s.plan = Some(Arc::downgrade(request.plan()));
        s.payload = Some(Arc::downgrade(&payload));
    }
    let index = s.attempts.len();
    s.attempts.push(AttemptFacts {
        attempt: number,
        parent: request.parent(),
        stage_ok: None,
        stage_parent: None,
        capacity: None,
        receipt_created: false,
        preflight_unavailable: false,
        commit: None,
        enqueue: EnqueueObservation::Absent,
        stream: None,
        error: None,
        response: None,
        ambiguous: None,
        retry: None,
        delivered: None,
        joined: None,
        failed: None,
        terminal: None,
    });
    s.event(index + 1, "attempt_bound_original_plan_payload");
    drop(s);
    Some(Attempt { script, index })
}
#[must_use]
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn staged_identity(
    request: &PacketHttpRequest,
    sequence: u64,
    number: u8,
) -> Option<Attempt> {
    let script = request_script(request)?;
    let mut s = script.state.lock().unwrap();
    let index = usize::from(number).checked_sub(1)?;
    if s.sequence != Some(sequence)
        || sequence != request.plan().sequence()
        || index >= s.attempts.len()
    {
        s.invalid = true;
        return None;
    }
    drop(s);
    Some(Attempt { script, index })
}
// This guard owns only actual channel permits, never commands or payloads.
// It cannot escape the synchronous stage_packet call or survive to a retry.
pub struct StageCapacityHold<'a, T> {
    permits: Option<mpsc::PermitIterator<'a, T>>,
    sender: &'a mpsc::Sender<T>,
    attempt: Attempt,
}
impl<T> Drop for StageCapacityHold<'_, T> {
    fn drop(&mut self) {
        let Some(permits) = self.permits.take() else {
            return;
        };
        let released = permits.len();
        drop(permits); // Tokio returns every unconsumed reservation here.
        let after = self.sender.capacity();
        let closed = self.sender.is_closed();
        self.attempt
            .update("original_stage_capacity_released", |a| {
                let Some(fact) = &mut a.capacity else {
                    return false;
                };
                let first = fact.released.replace(released).is_none()
                    && fact.capacity_after_release.replace(after).is_none();
                first && released == 64 && after == 64 && !closed
            });
    }
}
impl Attempt {
    // Change only a bounded transport copy handed to the original H2 DATA
    // sender. The frozen PacketReady/plan/payload and original body stay intact.
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn wire_body(&self, owner: Arc<[u8]>) -> Arc<[u8]> {
        if self.script.scenario != Scenario::Conflict || self.index != 1 {
            return owner;
        }
        let mut s = self.script.state.lock().unwrap();
        let original_digest = packet_payload_digest(&owner);
        let stream = s.attempts[self.index].stream;
        if s.wire_change.is_some()
            || stream.is_none()
            || owner.len() != self.script.payload_len
            || original_digest != self.script.digest
            || owner.is_empty()
        {
            s.invalid = true;
            return owner;
        }
        let mut wire = owner.to_vec();
        let original_byte = wire[0];
        wire[0] ^= 1;
        let change = WireChange {
            stream: stream.unwrap(),
            offset: 0,
            original_byte,
            wire_byte: wire[0],
            payload_len: wire.len(),
            original_digest,
            wire_digest: packet_payload_digest(&wire),
            owner_digest_after: packet_payload_digest(&owner),
            ready_digest_after: s
                .payload
                .as_ref()
                .and_then(Weak::upgrade)
                .map(|payload| packet_payload_digest(&payload)),
            plan_digest_after: s
                .plan
                .as_ref()
                .and_then(Weak::upgrade)
                .map(|plan| *plan.digest()),
        };
        s.wire_change = Some(change);
        s.event(2, "original_data_owner_transport_copy_changed");
        Arc::from(wire.into_boxed_slice())
    }
    pub fn failed(&self, error: PacketSendError) {
        self.update("original_l1_failed", |attempt| {
            attempt.failed.replace(error).is_none()
        });
    }
    pub fn stage_parent(&self, parent: StageParentFact) {
        self.update("original_stage_parent", |a| {
            a.stage_parent.replace(parent).is_none()
        });
    }
    #[must_use]
    pub fn hold_stage_capacity<'a, T>(
        &self,
        sender: &'a mpsc::Sender<T>,
    ) -> Option<StageCapacityHold<'a, T>> {
        if self.script.scenario != Scenario::FreshPreflight || self.index != 0 {
            return None;
        }
        // Exactly one atomic claim of the original whole 64-slot channel.
        // A pre-existing Full/Closed channel is an invalid fixture, not proof.
        let maximum = sender.max_capacity();
        let before = sender.capacity();
        if maximum != 64 || before != 64 || sender.is_closed() {
            self.update("invalid_stage_capacity_before_claim", |_| false);
            return None;
        }
        let Ok(permits) = sender.try_reserve_many(maximum) else {
            self.update("invalid_stage_capacity_claim_failed", |_| false);
            return None;
        };
        let claimed = permits.len();
        let held_capacity = sender.capacity();
        let fact = CapacityFact {
            max_capacity: maximum,
            before,
            claimed,
            held_capacity,
            original_reserve_full: false,
            closed_at_failure: false,
            released: None,
            capacity_after_release: None,
        };
        self.update("original_stage_capacity_claimed", |a| {
            a.capacity.replace(fact).is_none() && claimed == 64 && held_capacity == 0
        });
        Some(StageCapacityHold {
            permits: Some(permits),
            sender,
            attempt: self.clone(),
        })
    }
    pub fn reserve_failed(&self, full: bool, closed: bool) {
        self.update("original_stage_reserve_failed", |a| {
            let Some(fact) = &mut a.capacity else {
                return false;
            };
            let first = !fact.original_reserve_full;
            fact.original_reserve_full = full;
            fact.closed_at_failure = closed;
            first && full && !closed
        });
    }
    pub fn receipt_created(&self, receipt: &crate::xhttp_h2_parent::H2RequestJoinReceipt) {
        self.update("original_packet_receipt_created", |a| {
            let first = !a.receipt_created;
            a.receipt_created = true;
            first
        });
        self.retain_unknown_receipt(receipt);
    }
}

impl Attempt {
    fn update(&self, stage: &'static str, update: impl FnOnce(&mut AttemptFacts) -> bool) {
        let mut s = self.script.state.lock().unwrap();
        if !update(&mut s.attempts[self.index]) {
            s.invalid = true;
        }
        s.event(self.index + 1, stage);
    }
    pub fn staged(&self, ok: bool) {
        self.update("stage_return", |a| a.stage_ok.replace(ok).is_none());
    }
    pub fn committed(&self, present: bool, accepted: bool) {
        self.update("original_try_commit_return", |a| {
            a.commit.replace((present, accepted)).is_none()
        });
    }
    pub fn enqueue_started(&self) {
        self.update("enqueue_invoked", |a| a.enqueue.record_start());
    }
    pub fn enqueue_returned(&self) {
        self.update("enqueue_returned", |a| a.enqueue.record_return());
    }
    pub fn stream(&self, fact: StreamFact) {
        self.update("original_stream_assigned", |a| {
            a.stream.replace(fact).is_none()
        });
    }
    pub fn error(&self, stage: &'static str, error: &h2::Error) {
        let fact = ErrorFact {
            stage,
            remote: error.is_remote(),
            reset: error.is_reset(),
            transport: TransportErrorFact {
                io: error.is_io(),
                goaway: error.is_go_away(),
            },
            reason: error.reason(),
        };
        self.update("original_h2_error", |a| a.error.replace(fact).is_none());
    }
    pub fn response(&self, status: u16, ack: &PacketHttpAck) {
        let fact = AckFact::capture(ack);
        self.update("original_response_ack", |a| {
            a.response.replace((status, fact)).is_none()
        });
    }
    pub fn outcome(&self, outcome: &PacketHttpAttemptOutcome) {
        self.update("original_attempt_outcome", |a| match outcome {
            PacketHttpAttemptOutcome::Ambiguous(reason) => {
                a.ambiguous = Some(*reason);
                true
            }
            PacketHttpAttemptOutcome::PreflightUnavailable => {
                a.preflight_unavailable = true;
                true
            }
            PacketHttpAttemptOutcome::Response { .. } => true,
            PacketHttpAttemptOutcome::Terminal(reason) => {
                a.terminal.replace(*reason).is_none()
            }
        });
    }
    pub fn retry(&self, cause: PacketRetryCause, after: Duration) {
        self.update("original_l1_retry", |a| {
            a.retry.replace((cause, after)).is_none()
        });
    }
    pub fn delivered(&self, delivery: PacketDelivery) {
        self.update("original_l1_delivered", |a| {
            a.delivered.replace(delivery).is_none()
        });
    }
    pub fn joined(&self, joined: H2RequestJoinOutcome) {
        self.update("original_request_join", |a| {
            a.joined.replace(joined).is_none()
        });
    }
}

#[derive(Clone, Debug)]
pub struct ServerAttempt {
    script: Arc<Script>,
    index: usize,
}
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn server_start(
    protocol: &str,
    sequence: &str,
    payload: &[u8],
    trace: Option<Arc<RequestTrace>>,
) -> Option<ServerAttempt> {
    let script = lookup(protocol)?;
    let mut s = script.state.lock().unwrap();
    let sequence = sequence.parse::<u64>().ok();
    if sequence != s.sequence || payload.len() != script.payload_len || s.servers.len() >= 2 {
        s.invalid = true;
        return None;
    }
    let peer = trace.as_deref().map(RequestTrace::snapshot);
    let matching: Vec<_> = s
        .attempts
        .iter()
        .filter_map(|attempt| {
            let stream = attempt.stream?;
            let peer = peer.as_ref()?;
            (stream.tcp.is_some()
                && peer.tcp == stream.tcp
                && peer.identity.stream_id == stream.stream
                && peer.identity.method == "POST")
                .then_some(attempt.attempt)
        })
        .collect();
    if matching.len() != 1 {
        s.invalid = true;
        return None;
    }
    let attempt = matching[0];
    let expected_digest = if script.scenario == Scenario::Conflict && attempt == 2 {
        s.wire_change.map(|change| change.wire_digest)
    } else {
        Some(script.digest)
    };
    if expected_digest != Some(packet_payload_digest(payload)) {
        s.invalid = true;
        return None;
    }
    if s.servers.iter().any(|server| server.attempt == attempt) {
        s.invalid = true;
        return None;
    }
    let index = s.servers.len();
    s.servers.push(ServerFacts {
        attempt,
        trace,
        sequence: sequence?,
        digest: packet_payload_digest(payload),
        payload_len: payload.len(),
        admission: None,
        response_status: None,
        ack: None,
        reset_sent: false,
        ack_submitted: false,
        response_submitted: false,
        rejection: None,
    });
    s.event(usize::from(attempt), "original_server_post_payload");
    drop(s);
    Some(ServerAttempt { script, index })
}
impl ServerAttempt {
    // One bounded synchronous claim after original New admission, before the
    // owning router calls send_response. No waiting or callback under the lock.
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn admitted(
        &self,
        accepted: Option<PacketUpAccept>,
        status: u16,
        ack: Option<&[u8]>,
        rejection: Option<&PacketAdmissionRejection>,
    ) -> bool {
        let mut s = self.script.state.lock().unwrap();
        let sequence = s.sequence;
        let fact = &mut s.servers[self.index];
        let expected_conflict = self.script.scenario == Scenario::Conflict && fact.attempt == 2;
        let valid_response = if expected_conflict {
            accepted.is_none() && status == 500 && ack.is_none() && is_conflict(rejection)
        } else {
            accepted.is_some()
                && status == 200
                && rejection.is_none()
                && ack
                    == sequence
                        .map(|seq| seq.to_string())
                        .as_deref()
                        .map(str::as_bytes)
        };
        let valid = fact.admission.is_none() && fact.response_status.is_none() && valid_response;
        fact.admission = accepted;
        fact.response_status = Some(status);
        fact.ack = ack.map(|v| v.iter().copied().take(32).collect());
        fact.rejection = rejection.cloned();
        if !valid {
            s.invalid = true;
        }
        let attempt = s.servers[self.index].attempt;
        s.event(usize::from(attempt), "original_server_admission");
        if valid
            && matches!(
                self.script.scenario,
                Scenario::Duplicate | Scenario::Conflict
            )
            && attempt == 1
            && accepted == Some(PacketUpAccept::New)
            && s.resets == 0
        {
            s.resets = 1;
            true
        } else {
            false
        }
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn reset_sent(&self) {
        let mut s = self.script.state.lock().unwrap();
        if s.servers[self.index].reset_sent || s.servers[self.index].response_submitted {
            s.invalid = true;
        }
        s.servers[self.index].reset_sent = true;
        let attempt = usize::from(s.servers[self.index].attempt);
        s.event(attempt, "original_server_reset_sent_before_ack");
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn response_submitted(&self) {
        let mut s = self.script.state.lock().unwrap();
        if s.servers[self.index].response_submitted || s.servers[self.index].reset_sent {
            s.invalid = true;
        }
        s.servers[self.index].response_submitted = true;
        let has_ack = s.servers[self.index].ack.is_some();
        s.servers[self.index].ack_submitted = has_ack;
        let attempt = usize::from(s.servers[self.index].attempt);
        s.event(
            attempt,
            if has_ack {
                "original_server_ack_submitted"
            } else {
                "original_server_no_ack_response_submitted"
            },
        );
    }
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn stream_id(&self) -> u32 {
        self.script.state.lock().unwrap().servers[self.index]
            .trace
            .as_ref()
            .map_or(0, |trace| trace.snapshot().identity.stream_id)
    }
}

fn is_conflict(rejection: Option<&PacketAdmissionRejection>) -> bool {
    rejection.is_some_and(|fact| {
        fact.packet_error
            == Some(PacketUpServerError::Inbox(
                PacketInboxError::DuplicatePayloadConflict,
            ))
    })
}

fn verify_duplicate_attempts(snapshot: &Snapshot) -> io::Result<()> {
    check(
        !snapshot.invalid
            && snapshot.wire_change.is_none()
            && matches!(snapshot.payload_len, 1 | 64)
            && snapshot.attempts.len() == 2
            && snapshot.servers.len() == 2
            && snapshot.resets == 1,
        "R09 invalid trace/population",
    )?;
    let sequence = snapshot
        .sequence
        .ok_or_else(|| io::Error::other("R09 original sequence missing"))?;
    let first = &snapshot.attempts[0];
    let second = &snapshot.attempts[1];
    for attempt in &snapshot.attempts {
        check(
            attempt.stage_ok == Some(true)
                && attempt.stage_parent.is_some()
                && attempt.capacity.is_none()
                && attempt.receipt_created
                && !attempt.preflight_unavailable
                && attempt.commit == Some((true, true))
                && attempt.enqueue_started()
                && attempt.enqueue_returned()
                && attempt.joined == Some(H2RequestJoinOutcome::Joined),
            "R09 original stage/commit/enqueue/join gap",
        )?;
    }
    check(
        first.attempt == 1
            && first.parent == PacketParent::Existing
            && first.response.is_none()
            && first.ambiguous == Some(AmbiguousPacketFailure::Transport)
            && first.retry.is_some_and(|(cause, _)| {
                cause == PacketRetryCause::Ambiguous(AmbiguousPacketFailure::Transport)
            })
            && first.delivered.is_none()
            && first.error.as_ref().is_some_and(|e| {
                e.stage == "response"
                    && e.remote
                    && e.reset
                    && !e.transport.io
                    && !e.transport.goaway
                    && e.reason == Some(h2::Reason::CANCEL)
            }),
        "R09 first actual request failure/retry differs",
    )?;
    check(
        second.attempt == 2
            && second.parent == PacketParent::Fresh
            && second.error.is_none()
            && second.ambiguous.is_none()
            && second.retry.is_none()
            && second.response == Some((200, AckFact::Value(sequence.to_string().into_bytes())))
            && second.delivered.is_some_and(|d| {
                d.sequence() == sequence && d.mode() == PacketDeliveryMode::ExactAck
            }),
        "R09 original retry/ACK differs",
    )
}
fn verify_peer(snapshot: &Snapshot) -> io::Result<()> {
    let sequence = snapshot.sequence.unwrap();
    for server in &snapshot.servers {
        let matches: Vec<_> = snapshot
            .attempts
            .iter()
            .filter(|attempt| attempt.attempt == server.attempt)
            .collect();
        check(
            matches.len() == 1,
            "R09 peer has no unique original attempt",
        )?;
        check(
            snapshot
                .servers
                .iter()
                .filter(|s| s.attempt == server.attempt)
                .count()
                == 1,
            "R09 peer attempt repeated",
        )?;
        let trace = server
            .trace
            .as_ref()
            .ok_or_else(|| io::Error::other("R09 original server trace missing"))?
            .snapshot();
        let stream = matches[0]
            .stream
            .ok_or_else(|| io::Error::other("R09 original client stream missing"))?;
        let reset = snapshot.scenario == Scenario::Duplicate && server.attempt == 1;
        let admission = if snapshot.scenario == Scenario::Duplicate && server.attempt == 2 {
            PacketUpAccept::Duplicate
        } else {
            PacketUpAccept::New
        };
        check(
            stream.connection != 0
                && stream.stream != 0
                && stream.tcp.is_some()
                && trace.identity.stream_id == stream.stream
                && trace.tcp == stream.tcp
                && trace.identity.method == "POST"
                && !trace.invalid
                && !trace.identity.method_truncated
                && trace.request_completed_at.is_some()
                && trace.request_completion
                    == Some(if reset {
                        CompletionKind::RouteFailure
                    } else {
                        CompletionKind::Handled
                    })
                && server.sequence == sequence
                && server.digest == snapshot.digest
                && server.payload_len == snapshot.payload_len
                && server.response_status == Some(200)
                && server.ack == Some(sequence.to_string().into_bytes())
                && server.admission == Some(admission)
                && server.reset_sent == reset
                && server.ack_submitted != reset,
            "R09 original client/server admission and physical identity differ",
        )?;
    }
    let second = snapshot.attempts[1]
        .stream
        .ok_or_else(|| io::Error::other("R09 second physical stream absent"))?;
    let first = if snapshot.scenario == Scenario::Duplicate {
        let stream = snapshot.attempts[0]
            .stream
            .ok_or_else(|| io::Error::other("R09 first physical stream absent"))?;
        StageParentFact {
            owner: stream.owner,
            connection: stream.connection,
            tcp: stream.tcp,
        }
    } else {
        snapshot.attempts[0]
            .stage_parent
            .ok_or_else(|| io::Error::other("R09 preflight physical parent absent"))?
    };
    check(
        first.connection != 0
            && first.tcp.is_some()
            && first.owner != second.owner
            && first.connection != second.connection
            && first.tcp != second.tcp,
        "R09 Fresh retry reused original physical parent/connection/TCP",
    )?;
    check(
        snapshot.attempts[1]
            .stage_parent
            .is_some_and(|parent| parent.owner == second.owner),
        "R09 second lease owner differs from actual Fresh stream owner",
    )
}

fn verify_fresh_attempts(snapshot: &Snapshot) -> io::Result<()> {
    check(
        !snapshot.invalid
            && snapshot.wire_change.is_none()
            && matches!(snapshot.payload_len, 1 | 64)
            && snapshot.attempts.len() == 2
            && snapshot.servers.len() == 1
            && snapshot.resets == 0
            && snapshot.servers[0].attempt == 2,
        "R09 Fresh preflight population/registration differs",
    )?;
    let first = &snapshot.attempts[0];
    let second = &snapshot.attempts[1];
    let sequence = snapshot
        .sequence
        .ok_or_else(|| io::Error::other("R09 Fresh original sequence missing"))?;
    check(
        first.attempt == 1
            && first.parent == PacketParent::Existing
            && first.stage_ok == Some(false)
            && first.stage_parent.is_some()
            && first.commit.is_none()
            && !first.enqueue_started()
            && !first.enqueue_returned()
            && first.stream.is_none()
            && first.error.is_none()
            && first.response.is_none()
            && first.ambiguous.is_none()
            && first.delivered.is_none()
            && first.joined.is_none()
            && !first.receipt_created
            && first.preflight_unavailable
            && first
                .retry
                .is_some_and(|(cause, _)| cause == PacketRetryCause::PreflightUnavailable),
        "R09 preflight attempt acquired submission/request/peer credit",
    )?;
    let capacity = first
        .capacity
        .as_ref()
        .ok_or_else(|| io::Error::other("R09 real channel capacity claim missing"))?;
    check(
        capacity.max_capacity == 64
            && capacity.before == 64
            && capacity.claimed == 64
            && capacity.held_capacity == 0
            && capacity.original_reserve_full
            && !capacity.closed_at_failure
            && capacity.released == Some(64)
            && capacity.capacity_after_release == Some(64),
        "R09 original command64 claim/Full/release not proven",
    )?;
    check(
        second.attempt == 2
            && second.parent == PacketParent::Fresh
            && second.stage_ok == Some(true)
            && second.stage_parent.is_some()
            && second.capacity.is_none()
            && second.receipt_created
            && !second.preflight_unavailable
            && second.commit == Some((true, true))
            && second.enqueue_started()
            && second.enqueue_returned()
            && second.joined == Some(H2RequestJoinOutcome::Joined)
            && second.error.is_none()
            && second.ambiguous.is_none()
            && second.retry.is_none()
            && second.response == Some((200, AckFact::Value(sequence.to_string().into_bytes())))
            && second.delivered.is_some_and(|delivery| {
                delivery.sequence() == sequence && delivery.mode() == PacketDeliveryMode::ExactAck
            }),
        "R09 actual Fresh retry/ACK/join differs",
    )
}

fn verify_conflict_attempts(snapshot: &Snapshot) -> io::Result<()> {
    check(
        !snapshot.invalid
            && matches!(snapshot.payload_len, 1 | 64)
            && snapshot.attempts.len() == 2
            && snapshot.servers.len() == 2
            && snapshot.resets == 1,
        "R09 Conflict population/identity differs",
    )?;
    for attempt in &snapshot.attempts {
        check(
            attempt.stage_ok == Some(true)
                && attempt.stage_parent.is_some()
                && attempt.capacity.is_none()
                && attempt.receipt_created
                && !attempt.preflight_unavailable
                && attempt.commit == Some((true, true))
                && attempt.enqueue_started()
                && attempt.enqueue_returned()
                && attempt.joined == Some(H2RequestJoinOutcome::Joined),
            "R09 Conflict original commit/owner gap",
        )?;
    }
    let first = &snapshot.attempts[0];
    check(
        first.attempt == 1
            && first.parent == PacketParent::Existing
            && first.response.is_none()
            && first.ambiguous == Some(AmbiguousPacketFailure::Transport)
            && first.failed.is_none()
            && first.delivered.is_none()
            && first.retry.is_some_and(|(cause, _)| {
                cause == PacketRetryCause::Ambiguous(AmbiguousPacketFailure::Transport)
            })
            && first.error.as_ref().is_some_and(|error| {
                error.stage == "response"
                    && error.remote
                    && error.reset
                    && !error.transport.io
                    && !error.transport.goaway
                    && error.reason == Some(h2::Reason::CANCEL)
            }),
        "R09 Conflict first attempt did not take original legal retry",
    )?;
    let second = &snapshot.attempts[1];
    check(
        second.attempt == 2
            && second.parent == PacketParent::Fresh
            && second.response == Some((500, AckFact::Missing))
            && second.error.is_none()
            && second.ambiguous.is_none()
            && second.retry.is_none()
            && second.delivered.is_none()
            && second.failed == Some(PacketSendError::BadStatus(500)),
        "R09 HTTP500 was retried/ACKed or lost original typed error",
    )?;
    let change = snapshot
        .wire_change
        .ok_or_else(|| io::Error::other("R09 one original DATA copy change missing"))?;
    check(
        change.offset == 0
            && change.original_byte ^ change.wire_byte == 1
            && change.payload_len == snapshot.payload_len
            && change.original_digest == snapshot.digest
            && change.wire_digest != snapshot.digest
            && change.owner_digest_after == snapshot.digest
            && change.ready_digest_after == Some(snapshot.digest)
            && change.plan_digest_after == Some(snapshot.digest)
            && second.stream == Some(change.stream),
        "R09 wire change modified the original immutable owners or wrong stream",
    )
}
fn verify_conflict_peer(snapshot: &Snapshot) -> io::Result<()> {
    let sequence = snapshot
        .sequence
        .ok_or_else(|| io::Error::other("R09 Conflict sequence missing"))?;
    let change = snapshot.wire_change.unwrap();
    let mut streams = Vec::new();
    for (index, server) in snapshot.servers.iter().enumerate() {
        check(
            usize::from(server.attempt) == index + 1,
            "R09 Conflict peer/attempt association changed",
        )?;
        let trace = server
            .trace
            .as_deref()
            .ok_or_else(|| io::Error::other("R09 Conflict server trace missing"))?
            .snapshot();
        let stream = snapshot.attempts[index]
            .stream
            .ok_or_else(|| io::Error::other("R09 Conflict original stream missing"))?;
        check(
            stream.connection != 0
                && stream.stream != 0
                && stream.tcp.is_some()
                && trace.tcp == stream.tcp
                && trace.identity.stream_id == stream.stream
                && trace.identity.method == "POST"
                && !trace.identity.method_truncated
                && !trace.invalid
                && trace.request_completed_at.is_some()
                && server.sequence == sequence
                && server.payload_len == snapshot.payload_len,
            "R09 Conflict peer physical/request identity differs",
        )?;
        if index == 0 {
            check(
                server.digest == snapshot.digest
                    && server.admission == Some(PacketUpAccept::New)
                    && server.response_status == Some(200)
                    && server.ack == Some(sequence.to_string().into_bytes())
                    && server.reset_sent
                    && !server.response_submitted
                    && !server.ack_submitted
                    && server.rejection.is_none()
                    && trace.request_completion == Some(CompletionKind::RouteFailure),
                "R09 Conflict original New/reset/noACK gap",
            )?;
        } else {
            check(
                server.digest == change.wire_digest
                    && server.admission.is_none()
                    && server.response_status == Some(500)
                    && server.ack.is_none()
                    && !server.reset_sent
                    && server.response_submitted
                    && !server.ack_submitted
                    && is_conflict(server.rejection.as_ref())
                    && trace.request_completion
                        == Some(CompletionKind::PacketAdmissionRejected {
                            response_failed: false,
                        }),
                "R09 true DuplicatePayloadConflict/HTTP500/noACK missing",
            )?;
            let rejection = server.rejection.as_ref().unwrap();
            check(
                rejection.sequence == sequence && rejection.payload_bytes == snapshot.payload_len,
                "R09 typed conflict rejection identifies wrong original packet",
            )?;
        }
        streams.push(stream);
    }
    check(
        streams[0].owner != streams[1].owner
            && streams[0].connection != streams[1].connection
            && streams[0].tcp != streams[1].tcp,
        "R09 Conflict retry was not actually Fresh",
    )
}

fn ordinal(snapshot: &Snapshot, attempt: usize, stage: &'static str) -> io::Result<usize> {
    let events: Vec<_> = snapshot
        .events
        .iter()
        .filter(|e| e.attempt == attempt && e.stage == stage)
        .collect();
    check(events.len() == 1, "R09 event absent/repeated")?;
    Ok(events[0].ordinal)
}
/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
///
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn verify(snapshot: &Snapshot) -> io::Result<()> {
    if snapshot.scenario == Scenario::UnknownAckCancel {
        return unknown::verify(snapshot);
    }
    match snapshot.scenario {
        Scenario::Duplicate => verify_duplicate_attempts(snapshot)?,
        Scenario::FreshPreflight => verify_fresh_attempts(snapshot)?,
        Scenario::Conflict => verify_conflict_attempts(snapshot)?,
        Scenario::UnknownAckCancel => unreachable!("handled above"),
    }
    if snapshot.scenario == Scenario::Conflict {
        verify_conflict_peer(snapshot)?;
        let wire_change = ordinal(snapshot, 2, "original_data_owner_transport_copy_changed")?;
        check(
            ordinal(snapshot, 2, "original_stream_assigned")? < wire_change
                && wire_change < ordinal(snapshot, 2, "original_server_admission")?
                && ordinal(snapshot, 2, "original_request_join")?
                    < ordinal(snapshot, 2, "original_l1_failed")?,
            "R09 Conflict DATA change or failure preceded original owner completion",
        )?;
    } else {
        verify_peer(snapshot)?;
    }
    check(
        !snapshot.protocol.is_empty()
            && snapshot
                .events
                .windows(2)
                .all(|e| e[0].ordinal < e[1].ordinal && e[0].at <= e[1].at),
        "R09 original event order invalid",
    )?;
    let first_wire_attempt = if snapshot.scenario == Scenario::FreshPreflight {
        2
    } else {
        1
    };
    for attempt in first_wire_attempt..=2 {
        let stage = ordinal(snapshot, attempt, "stage_return")?;
        let commit = ordinal(snapshot, attempt, "original_try_commit_return")?;
        let enqueue = ordinal(snapshot, attempt, "enqueue_invoked")?;
        let stream = ordinal(snapshot, attempt, "original_stream_assigned")?;
        let admission = ordinal(snapshot, attempt, "original_server_admission")?;
        check(
            stage < commit && commit < enqueue && enqueue < stream && stream < admission,
            "R09 stage/commit/enqueue/wire/admission causal order differs",
        )?;
    }
    if snapshot.scenario == Scenario::FreshPreflight {
        let stages = [
            "original_stage_capacity_claimed",
            "original_stage_reserve_failed",
            "original_stage_capacity_released",
            "stage_return",
            "original_attempt_outcome",
            "original_l1_retry",
        ];
        for pair in stages.windows(2) {
            check(
                ordinal(snapshot, 1, pair[0])? < ordinal(snapshot, 1, pair[1])?,
                "R09 preflight capacity must release before stage return/retry",
            )?;
        }
    } else {
        check(
            ordinal(snapshot, 1, "original_server_admission")?
                < ordinal(snapshot, 1, "original_h2_error")?
                && ordinal(snapshot, 1, "original_request_join")?
                    < ordinal(snapshot, 1, "original_l1_retry")?,
            "R09 duplicate original request/peer error order differs",
        )?;
    }
    check(
        ordinal(snapshot, 1, "original_l1_retry")?
            < ordinal(snapshot, 2, "attempt_bound_original_plan_payload")?
            && ordinal(snapshot, 2, "original_response_ack")?
                < ordinal(
                    snapshot,
                    2,
                    if snapshot.scenario == Scenario::Conflict {
                        "original_l1_failed"
                    } else {
                        "original_l1_delivered"
                    },
                )?,
        "R09 actual retry/ACK causal order differs",
    )?;
    let first_retry = snapshot
        .events
        .iter()
        .find(|event| event.attempt == 1 && event.stage == "original_l1_retry")
        .unwrap();
    let second_attempt = snapshot
        .events
        .iter()
        .find(|event| event.attempt == 2 && event.stage == "attempt_bound_original_plan_payload")
        .unwrap();
    let delay = snapshot.attempts[0].retry.unwrap().1;
    check(
        second_attempt.at.saturating_duration_since(first_retry.at) >= delay,
        "R09 original retry delay was shortened",
    )
}
