// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Constant metadata proving an accepted DATA EOS before remote `NO_ERROR`.
//! Raw frame completeness alone never grants EOF. No payload or HPACK retained.
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, Weak};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResponseCompleteFact {
    /// Original pre-send registration call, not a wire protocol id.
    pub request_registration_id: u64,
    pub connection_id: u64,
    pub owner_id: u64,
    pub stream_id: u32,
    pub eos_order: u64,
    pub reset_order: u64,
    pub rst_observation_sequence: u64,
    pub data_frames: u64,
    pub data_bytes: u64,
    pub eos_payload_bytes: u32,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResponseCompletionReport {
    pub open_guards_started: u64,
    pub open_guards_finished: u64,
    pub active_open_guards: u64,
    pub witnesses_bound: u64,
    pub witnesses_dropped: u64,
    pub active_witnesses: u64,
    pub witness_peak: u64,
    pub early_metadata_peak: u64,
    pub invalid_observations: u64,
    pub unavailable_bindings: u64,
    pub preserved_complete_no_error: u64,
    pub rejected_no_error: u64,
    pub witness_state_bytes: usize,
    pub last_complete: Option<ResponseCompleteFact>,
}
impl ResponseCompletionReport {
    #[cfg(any(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
    pub fn merge(&mut self, other: Self) {
        macro_rules! add {($($f:ident),*)=>{$(self.$f=self.$f.saturating_add(other.$f);)*};}
        add!(
            open_guards_started,
            open_guards_finished,
            active_open_guards,
            witnesses_bound,
            witnesses_dropped,
            active_witnesses,
            preserved_complete_no_error,
            rejected_no_error,
            invalid_observations,
            unavailable_bindings
        );
        self.witness_peak = self.witness_peak.max(other.witness_peak);
        self.early_metadata_peak = self.early_metadata_peak.max(other.early_metadata_peak);
        self.witness_state_bytes = self.witness_state_bytes.max(other.witness_state_bytes);
        if other.last_complete.is_some_and(|other| {
            self.last_complete.is_none_or(|current| {
                other.rst_observation_sequence > current.rst_observation_sequence
            })
        }) {
            self.last_complete = other.last_complete;
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    connection: u64,
    owner: u64,
    stream: u32,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum ProofUsage {
    #[default]
    Unused,
    Used,
}

#[derive(Clone, Debug, Default)]
struct State {
    raw_frames: u64,
    raw_bytes: u64,
    accepted_frames: u64,
    accepted_bytes: u64,
    eos: Option<(u64, u64, u64, u32)>,
    reset: Option<(u64, u64)>,
    headers_accepted: bool,
    non_data_end: Option<NonZeroU64>,
    hard: bool,
    invalid: bool,
    usage: ProofUsage,
}
impl State {
    fn data(&mut self, length: u32, end: bool, order: u64) {
        if self.eos.is_some() || self.non_data_end.is_some() {
            self.invalid = true;
        }
        if let Some(count) = self.raw_frames.checked_add(1) {
            self.raw_frames = count;
        } else {
            self.invalid = true;
        }
        if let Some(count) = self.raw_bytes.checked_add(u64::from(length)) {
            self.raw_bytes = count;
        } else {
            self.invalid = true;
        }
        if end && self.eos.is_none() {
            self.eos = Some((order, self.raw_frames, self.raw_bytes, length));
        }
    }
    fn reset(&mut self, code: u32, order: u64, sequence: u64) {
        if code != 0 || self.reset.is_some() {
            self.hard = true;
        } else {
            self.reset = Some((order, sequence));
        }
    }
    fn accept(&mut self, length: usize) {
        match (
            self.accepted_frames.checked_add(1),
            self.accepted_bytes.checked_add(length as u64),
        ) {
            (Some(frames), Some(bytes)) => {
                self.accepted_frames = frames;
                self.accepted_bytes = bytes;
            }
            _ => self.invalid = true,
        }
        if self.accepted_frames > self.raw_frames || self.accepted_bytes > self.raw_bytes {
            self.invalid = true;
        }
        if let Some((_, ordinal, bytes, payload)) = self.eos
            && self.accepted_frames == ordinal
            && (self.accepted_bytes != bytes || length != payload as usize)
        {
            self.invalid = true;
        }
    }
    fn proof(&self, key: Key) -> Option<ResponseCompleteFact> {
        let (eos_order, ordinal, bytes, payload) = self.eos?;
        let (reset_order, sequence) = self.reset?;
        (self.headers_accepted
            && !self.hard
            && !self.invalid
            && self.usage == ProofUsage::Unused
            && self.accepted_frames == ordinal
            && self.raw_frames == ordinal
            && self.accepted_bytes == bytes
            && self.raw_bytes == bytes
            && reset_order > eos_order)
            .then_some(ResponseCompleteFact {
                request_registration_id: 0,
                connection_id: key.connection,
                owner_id: key.owner,
                stream_id: key.stream,
                eos_order,
                reset_order,
                rst_observation_sequence: sequence,
                data_frames: ordinal,
                data_bytes: bytes,
                eos_payload_bytes: payload,
            })
    }

    fn empty_post_ended_before_reset(&self) -> bool {
        self.headers_accepted
            && self.raw_frames == 0
            && !self.hard
            && !self.invalid
            && self.non_data_end.zip(self.reset).is_some_and(|(end, (reset, _))| {
                end.get() < reset
            })
    }
}
#[derive(Default)]
struct Pending {
    count: usize,
    invalid: bool,
    early: BTreeMap<u32, State>,
}
#[derive(Default)]
struct RegistryState {
    connections: BTreeMap<u64, u64>,
    assigned: BTreeMap<(u64, u64), u32>,
    pending: BTreeMap<(u64, u64), Pending>,
    live: BTreeMap<Key, Weak<WitnessInner>>,
    order: u64,
    report: ResponseCompletionReport,
}
#[derive(Clone, Default)]
pub struct Registry(Arc<Mutex<RegistryState>>);
impl Registry {
    pub fn assigned(&self, owner: u64, connection: u64, stream: u32) {
        let mut s = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let value = s.assigned.entry((owner, connection)).or_default();
        *value = (*value).max(stream);
    }
    pub fn unavailable_open(&self, owner: u64) -> OpenGuard {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .report
            .unavailable_bindings += 1;
        OpenGuard {
            registry: self.clone(),
            owner,
            connection: None,
            id: 0,
            active: false,
        }
    }
    pub fn attach(&self, owner: u64, connection: u64) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .connections
            .insert(owner, connection);
    }
    pub fn detach(&self, owner: u64, connection: u64) {
        let mut s = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.connections.get(&owner) == Some(&connection) {
            s.connections.remove(&owner);
        }
        s.assigned.remove(&(owner, connection));
        s.pending.remove(&(owner, connection));
        s.live
            .retain(|key, _| key.owner != owner || key.connection != connection);
    }
    pub fn snapshot(&self) -> ResponseCompletionReport {
        let mut r = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .report;
        r.witness_state_bytes = std::mem::size_of::<WitnessInner>();
        r
    }
    pub fn begin_open(&self, owner: u64) -> OpenGuard {
        let mut s = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        s.live.retain(|_, weak| weak.strong_count() != 0);
        let connection = s.connections.get(&owner).copied();
        if let Some(connection) = connection {
            s.pending.entry((owner, connection)).or_default().count += 1;
            s.report.open_guards_started += 1;
            s.report.active_open_guards += 1;
        } else {
            s.report.unavailable_bindings += 1;
        }
        let id = s.report.open_guards_started;
        OpenGuard {
            registry: self.clone(),
            owner,
            connection,
            id,
            active: connection.is_some(),
        }
    }
    fn update(
        &self,
        owner: u64,
        connection: u64,
        stream: u32,
        change: impl FnOnce(&mut State, u64),
    ) {
        let mut s = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        s.order = s.order.saturating_add(1);
        let order = s.order;
        let key = Key {
            connection,
            owner,
            stream,
        };
        if let Some(inner) = s.live.get(&key).and_then(Weak::upgrade) {
            drop(s);
            let invalid = {
                let mut state = inner
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let was = state.invalid;
                change(&mut state, order);
                !was && state.invalid
            };
            if invalid {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .report
                    .invalid_observations += 1;
            }
            return;
        }
        // Late frames for retired requests must not consume an unrelated
        // currently-opening request's finite early-publication metadata slot.
        if stream <= s.assigned.get(&(owner, connection)).copied().unwrap_or(0) {
            return;
        }
        let Some(pending) = s.pending.get_mut(&(owner, connection)) else {
            return;
        };
        if pending.count == 0 {
            return;
        }
        if !pending.early.contains_key(&stream) && pending.early.len() >= pending.count {
            pending.invalid = true;
            s.report.invalid_observations += 1;
            return;
        }
        let state = pending.early.entry(stream).or_default();
        let was = state.invalid;
        change(state, order);
        let invalid = !was && state.invalid;
        let count = pending.early.len() as u64;
        if invalid {
            s.report.invalid_observations += 1;
        }
        s.report.early_metadata_peak = s.report.early_metadata_peak.max(count);
    }
    pub fn data(
        &self,
        owner: u64,
        connection: u64,
        stream: u32,
        length: u32,
        flags: u8,
        pad: Option<u8>,
    ) {
        if stream == 0 {
            return;
        }
        let payload = if flags & 8 == 0 {
            Some(length)
        } else {
            pad.and_then(|pad| length.checked_sub(1 + u32::from(pad)))
        };
        self.update(owner, connection, stream, |state, order| match payload {
            Some(bytes) => state.data(bytes, flags & 1 != 0, order),
            None => state.invalid = true,
        });
    }
    pub fn reset(&self, owner: u64, connection: u64, stream: u32, code: u32, sequence: u64) {
        self.update(owner, connection, stream, |state, order| {
            state.reset(code, order, sequence);
        });
    }
    // The application response proof requires DATA EOS. The separate POST
    // control proof can use the terminal headers of an empty response.
    pub fn headers(&self, owner: u64, connection: u64, stream: u32, end: bool) {
        self.update(owner, connection, stream, |state, order| {
            if state.eos.is_some() {
                state.invalid = true;
            }
            if end {
                state.invalid |= state.non_data_end.is_some();
                state.non_data_end = NonZeroU64::new(order);
            }
        });
    }
}
pub struct OpenGuard {
    registry: Registry,
    owner: u64,
    connection: Option<u64>,
    id: u64,
    active: bool,
}
impl OpenGuard {
    pub fn bind(mut self, stream: u32) -> Option<Witness> {
        let connection = self.connection?;
        let mut registry = self
            .registry
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = Key {
            owner: self.owner,
            connection,
            stream,
        };
        let mut state = registry
            .pending
            .get_mut(&(self.owner, connection))
            .map_or_else(
                || State { invalid: true, ..State::default() },
                |pending| {
                    let mut state = pending.early.remove(&stream).unwrap_or_default();
                    state.invalid |= pending.invalid;
                    state
                },
            );
        if stream == 0
            || registry
                .live
                .get(&key)
                .is_some_and(|weak| weak.strong_count() != 0)
        {
            registry.report.invalid_observations += 1;
            registry.report.unavailable_bindings += 1;
            drop(registry);
            self.finish();
            return None;
        }
        let assigned = registry
            .assigned
            .entry((self.owner, connection))
            .or_default();
        if stream <= *assigned {
            state.invalid = true;
        }
        *assigned = (*assigned).max(stream);
        let inner = Arc::new(WitnessInner {
            key,
            open_id: self.id,
            state: Mutex::new(state),
            registry: Arc::downgrade(&self.registry.0),
        });
        registry.live.insert(key, Arc::downgrade(&inner));
        registry.report.witnesses_bound += 1;
        registry.report.active_witnesses += 1;
        registry.report.witness_peak = registry
            .report
            .witness_peak
            .max(registry.report.active_witnesses);
        drop(registry);
        self.finish();
        Some(Witness(inner))
    }
    fn finish(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let mut s = self
            .registry
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(connection) = self.connection
            && let Some(pending) = s.pending.get_mut(&(self.owner, connection))
        {
            pending.count -= 1;
            if pending.count == 0 {
                s.pending.remove(&(self.owner, connection));
            }
        }
        s.report.open_guards_finished += 1;
        s.report.active_open_guards -= 1;
    }
}
impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.finish();
    }
}
struct WitnessInner {
    key: Key,
    open_id: u64,
    state: Mutex<State>,
    registry: Weak<Mutex<RegistryState>>,
}
impl Drop for WitnessInner {
    fn drop(&mut self) {
        if let Some(registry) = self.registry.upgrade() {
            let mut s = registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            s.live.remove(&self.key);
            s.report.witnesses_dropped += 1;
            s.report.active_witnesses -= 1;
        }
    }
}
#[derive(Clone)]
pub struct Witness(Arc<WitnessInner>);
impl Witness {
    // Immutable identity already bound when this actual request was opened.
    // No registry/state lock, protocol observation, or cancellation consumption.
    #[cfg(feature = "experimental-h2-async")]
    pub fn diagnostic_identity(&self) -> (u64, u64, u32, u64) {
        (self.0.key.owner, self.0.key.connection, self.0.key.stream, self.0.open_id)
    }

    pub fn headers_accepted(&self, stream: u32) {
        let mut state = self
            .0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.headers_accepted = true;
        state.invalid |= stream != self.0.key.stream;
    }
    pub fn accepted_data(&self, length: usize) {
        let invalid = {
            let mut state = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let was = state.invalid;
            state.accept(length);
            !was && state.invalid
        };
        if invalid
            && let Some(registry) = self.0.registry.upgrade()
        {
            registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .report
                .invalid_observations += 1;
        }
    }
    pub fn hard_failure(&self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .hard = true;
    }

    /// The caller must have accepted a 200 for this control-only POST.
    /// A terminal header on this stream precedes the exact peer `NO_ERROR`.
    pub fn completed_empty_post_before_no_error(&self, error: &h2::Error) -> bool {
        is_remote_no_error(error)
            && self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .empty_post_ended_before_reset()
    }

    pub fn preserve_completed_response(&self, error: &h2::Error) -> bool {
        let precise = is_remote_no_error(error);
        let fact = {
            let mut s = self
                .0
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let fact = precise
                .then(|| s.proof(self.0.key))
                .flatten()
                .map(|mut fact| {
                    fact.request_registration_id = self.0.open_id;
                    fact
                });
            if fact.is_some() {
                s.usage = ProofUsage::Used;
            } else {
                s.hard = true;
            }
            fact
        };
        if let Some(registry) = self.0.registry.upgrade() {
            let mut r = registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(fact) = fact {
                r.report.preserved_complete_no_error += 1;
                r.report.last_complete = Some(fact);
            } else if error.reason() == Some(h2::Reason::NO_ERROR) {
                r.report.rejected_no_error += 1;
            }
        }
        fact.is_some()
    }
}

fn is_remote_no_error(error: &h2::Error) -> bool {
    error.is_remote()
        && error.is_reset()
        && !error.is_io()
        && !error.is_go_away()
        && error.reason() == Some(h2::Reason::NO_ERROR)
}

#[cfg(test)]
mod controls {
    use super::*;

    #[test]
    fn empty_post_control_uses_accepted_headers_and_same_stream_wire_order() {
        for case in 0..6 {
            let registry = Registry::default();
            registry.attach(0, 101);
            let witness = registry.begin_open(0).bind(1).unwrap();
            if case != 1 {
                witness.headers_accepted(1);
            }
            if case == 2 {
                registry.reset(0, 101, 1, 0, 7);
            }
            if case == 3 {
                registry.data(0, 101, 1, 3, 0, None);
            }
            registry.headers(0, 101, 1, case != 4);
            if case != 2 {
                registry.reset(0, 101, if case == 5 { 3 } else { 1 }, 0, 7);
            }
            let state = witness.0.state.lock().unwrap();
            assert_eq!(state.empty_post_ended_before_reset(), case == 0);
            assert!(state.proof(witness.0.key).is_none());
        }
    }
    fn complete(late: bool) -> (Registry, Witness) {
        let r = Registry::default();
        r.attach(0, 101);
        let open = r.begin_open(0);
        let mut open = Some(open);
        let mut witness = if late {
            None
        } else {
            open.take().unwrap().bind(1)
        };
        r.data(0, 101, 1, 8, 0, None);
        r.data(0, 101, 1, 0, 1, None);
        r.reset(0, 101, 1, 0, 17);
        if late {
            witness = open.take().unwrap().bind(1);
        }
        let witness = witness.unwrap();
        witness.headers_accepted(1);
        witness.accepted_data(8);
        witness.accepted_data(0);
        (r, witness)
    }
    #[test]
    fn accepted_zero_data_eos_and_early_binding_race_have_exact_matching_proof() {
        for late in [false, true] {
            let (registry, witness) = complete(late);
            let proof = witness
                .0
                .state
                .lock()
                .unwrap()
                .proof(witness.0.key)
                .unwrap();
            assert_eq!(
                (proof.owner_id, proof.connection_id, proof.stream_id),
                (0, 101, 1)
            );
            assert_eq!(
                (proof.data_frames, proof.data_bytes, proof.eos_payload_bytes),
                (2, 8, 0)
            );
            assert_eq!(proof.rst_observation_sequence, 17);
            drop(witness);
            let r = registry.snapshot();
            assert_eq!(r.active_open_guards, 0);
            assert_eq!(r.active_witnesses, 0);
            assert_eq!(r.witnesses_bound, r.witnesses_dropped);
        }
    }
    #[test]
    fn complete_wire_eos_without_actual_h2_acceptance_is_insufficient() {
        let r = Registry::default();
        r.attach(2, 3);
        let witness = r.begin_open(2).bind(1).unwrap();
        witness.headers_accepted(1);
        r.data(2, 3, 1, 8, 1, None);
        r.reset(2, 3, 1, 0, 5);
        assert!(
            witness
                .0
                .state
                .lock()
                .unwrap()
                .proof(witness.0.key)
                .is_none()
        );
        witness.accepted_data(7);
        assert!(
            witness
                .0
                .state
                .lock()
                .unwrap()
                .proof(witness.0.key)
                .is_none()
        );
    }
    #[test]
    fn no_eos_wrong_stream_or_connection_and_reset_before_eos_never_prove_completion() {
        for wrong in 0..5 {
            let r = Registry::default();
            r.attach(0, 11);
            let witness = r.begin_open(0).bind(1).unwrap();
            witness.headers_accepted(if wrong == 4 { 3 } else { 1 });
            if wrong == 3 {
                r.reset(0, 11, 1, 0, 10);
            }
            r.data(
                0,
                if wrong == 2 { 12 } else { 11 },
                if wrong == 1 { 3 } else { 1 },
                0,
                u8::from(wrong != 0),
                None,
            );
            if wrong != 3 {
                r.reset(0, 11, 1, 0, 10);
            }
            witness.accepted_data(0);
            assert!(
                witness
                    .0
                    .state
                    .lock()
                    .unwrap()
                    .proof(witness.0.key)
                    .is_none()
            );
        }
    }
    #[test]
    fn previous_hard_credit_failure_other_reset_and_data_after_eos_are_not_erased() {
        for variant in 0..4 {
            let (r, w) = complete(false);
            match variant {
                0 => w.hard_failure(),
                1 => r.reset(0, 101, 1, 8, 18),
                2 => r.data(0, 101, 1, 0, 0, None),
                _ => r.headers(0, 101, 1, false),
            }
            assert!(w.0.state.lock().unwrap().proof(w.0.key).is_none());
        }
    }
    #[test]
    fn padded_data_uses_actual_unpadded_payload_and_malformed_padding_fails_closed() {
        for bad in [false, true] {
            let r = Registry::default();
            r.attach(1, 2);
            let w = r.begin_open(1).bind(1).unwrap();
            w.headers_accepted(1);
            r.data(1, 2, 1, 12, 9, Some(if bad { 12 } else { 3 }));
            r.reset(1, 2, 1, 0, 9);
            w.accepted_data(8);
            assert_eq!(w.0.state.lock().unwrap().proof(w.0.key).is_some(), !bad);
        }
    }
    #[test]
    fn local_no_error_and_header_only_evidence_do_not_become_normal_eof() {
        let (_, w) = complete(false);
        let local: h2::Error = h2::Reason::NO_ERROR.into();
        assert!(!w.preserve_completed_response(&local));
        let r = Registry::default();
        r.attach(1, 1);
        let w = r.begin_open(1).bind(1).unwrap();
        w.headers_accepted(1);
        r.reset(1, 1, 1, 0, 8);
        assert!(w.0.state.lock().unwrap().proof(w.0.key).is_none());
    }
    #[test]
    fn retired_stream_late_reset_cannot_occupy_another_open_guard_slot() {
        let r = Registry::default();
        r.attach(1, 1);
        drop(r.begin_open(1).bind(1));
        let open = r.begin_open(1);
        r.reset(1, 1, 1, 0, 1);
        r.data(1, 1, 3, 0, 1, None);
        r.reset(1, 1, 3, 0, 2);
        let w = open.bind(3).unwrap();
        w.headers_accepted(3);
        w.accepted_data(0);
        assert!(w.0.state.lock().unwrap().proof(w.0.key).is_some());
        drop(w);
        assert_eq!(r.snapshot().active_open_guards, 0);
        assert_eq!(r.snapshot().active_witnesses, 0);
    }
    #[test]
    fn early_metadata_is_bounded_by_original_pending_opens_and_clear_on_drop() {
        let r = Registry::default();
        r.attach(1, 1);
        let open = r.begin_open(1);
        r.data(1, 1, 1, 0, 1, None);
        r.data(1, 1, 3, 0, 1, None);
        assert_eq!(r.snapshot().early_metadata_peak, 1);
        let w = open.bind(1).unwrap();
        w.headers_accepted(1);
        r.reset(1, 1, 1, 0, 3);
        w.accepted_data(0);
        assert!(w.0.state.lock().unwrap().proof(w.0.key).is_none());
        drop(w);
        assert!(r.0.lock().unwrap().pending.is_empty());
    }
}
