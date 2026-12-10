// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Observation of one original admitted POST while its ACK is still unsent.
use super::{Instant, H2RequestJoinOutcome, Attempt, Scenario, ServerAttempt, PacketUpAccept, Script, io, check, lookup, Snapshot, PacketParent, PacketTerminalFailure, PacketSendError, AttemptFacts, CompletionKind, ordinal};
use crate::xhttp_h2_parent::H2RequestJoinReceipt;

#[derive(Clone)]
struct Receipt(H2RequestJoinReceipt);
impl std::fmt::Debug for Receipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("OriginalPostReceipt")
            .field(&self.0.join_outcome())
            .finish()
    }
}
#[derive(Debug, Default)]
pub(super) struct UnknownState {
    receipt: Option<Receipt>,
    held_at: Option<Instant>,
    target_consumed_at: Option<Instant>,
    cancel_requested_at: Option<Instant>,
    request_ended_at: Option<Instant>,
    peer_reset: Option<h2::Reason>,
    other_end: Option<String>,
    close_accepted_at: Option<Instant>,
}
#[derive(Clone, Debug)]
pub struct UnknownSnapshot {
    pub held_at: Option<Instant>,
    pub target_consumed_at: Option<Instant>,
    pub cancel_requested_at: Option<Instant>,
    pub request_ended_at: Option<Instant>,
    pub peer_reset: Option<h2::Reason>,
    pub other_end: Option<String>,
    pub close_accepted_at: Option<Instant>,
    pub receipt_join: Option<H2RequestJoinOutcome>,
}
impl UnknownState {
    pub(super) fn snapshot(&self) -> UnknownSnapshot {
        UnknownSnapshot {
            held_at: self.held_at,
            target_consumed_at: self.target_consumed_at,
            cancel_requested_at: self.cancel_requested_at,
            request_ended_at: self.request_ended_at,
            peer_reset: self.peer_reset,
            other_end: self.other_end.clone(),
            close_accepted_at: self.close_accepted_at,
            receipt_join: self
                .receipt
                .as_ref()
                .and_then(|receipt| receipt.0.join_outcome()),
        }
    }
}
impl Attempt {
    pub(super) fn retain_unknown_receipt(&self, receipt: &H2RequestJoinReceipt) {
        if self.script.scenario != Scenario::UnknownAckCancel {
            return;
        }
        let mut state = self.script.state.lock().unwrap();
        if self.index != 0 || state.unknown.receipt.is_some() {
            state.invalid = true;
            return;
        }
        // This is only the original completion state, not a task/socket lease.
        state.unknown.receipt = Some(Receipt(receipt.clone()));
    }
}
impl ServerAttempt {
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn hold_unknown_ack(&self) -> bool {
        if self.script.scenario != Scenario::UnknownAckCancel {
            return false;
        }
        let mut state = self.script.state.lock().unwrap();
        let fact = &state.servers[self.index];
        if state.invalid
            || self.index != 0
            || fact.attempt != 1
            || fact.admission != Some(PacketUpAccept::New)
            || fact.response_status != Some(200)
            || fact.reset_sent
            || fact.response_submitted
            || state.unknown.held_at.is_some()
        {
            state.invalid = true;
            return false;
        }
        state.unknown.held_at = Some(Instant::now());
        state.event(1, "original_server_ack_unsent_waiting_for_request_end");
        true
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn unknown_request_ended(&self, end: &crate::H2PacketRequestEnd) {
        let mut state = self.script.state.lock().unwrap();
        if state
            .unknown
            .request_ended_at
            .replace(Instant::now())
            .is_some()
        {
            state.invalid = true;
        }
        match end {
            crate::H2PacketRequestEnd::PeerReset(reason) => {
                state.unknown.peer_reset = Some(*reason);
            }
            other => state.unknown.other_end = Some(other.to_string()),
        }
        state.event(1, "original_server_request_end_observed");
    }
}
impl Script {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn unknown_ready(&self) -> io::Result<bool> {
        let state = self.state.lock().unwrap();
        check(
            self.scenario == Scenario::UnknownAckCancel && !state.invalid,
            "unknown ACK fixture identity/trace invalid",
        )?;
        Ok(state.unknown.held_at.is_some())
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn mark_unknown_cancel(&self, consumed: Instant) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        check(
            self.scenario == Scenario::UnknownAckCancel
                && !state.invalid
                && state.attempts.len() == 1
                && state.servers.len() == 1,
            "unknown ACK cancellation has wrong original population",
        )?;
        let attempt = &state.attempts[0];
        let server = &state.servers[0];
        check(
            attempt.commit == Some((true, true))
                && attempt.enqueue_returned()
                && attempt.stream.is_some()
                && attempt.response.is_none()
                && attempt.failed.is_none()
                && attempt.delivered.is_none()
                && attempt.retry.is_none()
                && !server.response_submitted
                && !server.ack_submitted
                && !server.reset_sent
                && state.unknown.held_at.is_some()
                && state.unknown.request_ended_at.is_none()
                && state.unknown.cancel_requested_at.is_none()
                && state
                    .unknown
                    .receipt
                    .as_ref()
                    .is_some_and(|r| r.0.join_outcome().is_none()),
            "original POST no longer pending with ACK unknown at cancellation",
        )?;
        let now = Instant::now();
        check(
            consumed <= now,
            "target consumption observation is from the future",
        )?;
        state.unknown.target_consumed_at = Some(consumed);
        state.unknown.cancel_requested_at = Some(now);
        state.event(
            1,
            "original_cancellation_requested_after_target_consumption",
        );
        Ok(())
    }
}
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn unknown_close_accepted(protocol: &str) {
    let Some(script) = lookup(protocol) else {
        return;
    };
    if script.scenario != Scenario::UnknownAckCancel {
        return;
    }
    let mut state = script.state.lock().unwrap();
    if state
        .unknown
        .close_accepted_at
        .replace(Instant::now())
        .is_some()
        || state.unknown.cancel_requested_at.is_none()
    {
        state.invalid = true;
    }
    state.event(1, "original_h2_close_removed_registered_session");
}
pub(super) fn verify(snapshot: &Snapshot) -> io::Result<()> {
    check(
        !snapshot.invalid
            && !snapshot.protocol.is_empty()
            && matches!(snapshot.payload_len, 1 | 64)
            && snapshot.attempts.len() == 1
            && snapshot.servers.len() == 1
            && snapshot.resets == 0
            && snapshot.wire_change.is_none(),
        "unknown ACK original population/registration differs",
    )?;
    let attempt = &snapshot.attempts[0];
    check(
        attempt.attempt == 1
            && attempt.parent == PacketParent::Existing
            && attempt.stage_ok == Some(true)
            && attempt.stage_parent.is_some()
            && attempt.capacity.is_none()
            && attempt.receipt_created
            && !attempt.preflight_unavailable
            && attempt.commit == Some((true, true))
            && attempt.enqueue_started()
            && attempt.enqueue_returned()
            && attempt.response.is_none()
            && attempt.retry.is_none()
            && attempt.delivered.is_none()
            && attempt.ambiguous.is_none()
            && attempt.error.is_none()
            && attempt.terminal == Some(PacketTerminalFailure::Cancelled)
            && attempt.failed == Some(PacketSendError::Terminal(PacketTerminalFailure::Cancelled))
            && attempt.joined == Some(H2RequestJoinOutcome::Joined),
        "unknown ACK attempt was replayed/ACKed or lost original commit",
    )?;
    verify_peer(snapshot, attempt)?;
    verify_cancellation(snapshot)
}
fn verify_peer(snapshot: &Snapshot, attempt: &AttemptFacts) -> io::Result<()> {
    let stream = attempt
        .stream
        .ok_or_else(|| io::Error::other("original POST stream absent"))?;
    let server = &snapshot.servers[0];
    let trace = server
        .trace
        .as_deref()
        .ok_or_else(|| io::Error::other("original POST trace absent"))?
        .snapshot();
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
            && trace.request_completion == Some(CompletionKind::RouteFailure)
            && server.attempt == 1
            && Some(server.sequence) == snapshot.sequence
            && server.digest == snapshot.digest
            && server.payload_len == snapshot.payload_len
            && server.admission == Some(PacketUpAccept::New)
            && server.response_status == Some(200)
            && server.ack
                == snapshot
                    .sequence
                    .map(|sequence| sequence.to_string().into_bytes())
            && !server.response_submitted
            && !server.ack_submitted
            && !server.reset_sent
            && server.rejection.is_none(),
        "unknown ACK peer admission/unsent response/identity differs",
    )
}
fn verify_cancellation(snapshot: &Snapshot) -> io::Result<()> {
    let unknown = &snapshot.unknown;
    check(
        unknown.peer_reset == Some(h2::Reason::CANCEL)
            && unknown.other_end.is_none()
            && unknown.receipt_join == Some(H2RequestJoinOutcome::Joined)
            && unknown
                .held_at
                .zip(unknown.cancel_requested_at)
                .is_some_and(|(held, cancel)| held <= cancel)
            && unknown
                .target_consumed_at
                .zip(unknown.cancel_requested_at)
                .is_some_and(|(consumed, cancel)| consumed <= cancel)
            && unknown
                .cancel_requested_at
                .zip(unknown.request_ended_at)
                .is_some_and(|(cancel, end)| cancel <= end)
            && unknown
                .cancel_requested_at
                .zip(unknown.close_accepted_at)
                .is_some_and(|(cancel, close)| cancel <= close),
        "unknown ACK original cancellation/reset/receipt/Close proof missing",
    )?;
    let stages = [
        "stage_return",
        "original_try_commit_return",
        "enqueue_invoked",
        "original_stream_assigned",
        "original_server_admission",
        "original_server_ack_unsent_waiting_for_request_end",
        "original_cancellation_requested_after_target_consumption",
        "original_server_request_end_observed",
    ];
    for pair in stages.windows(2) {
        check(
            ordinal(snapshot, 1, pair[0])? < ordinal(snapshot, 1, pair[1])?,
            "unknown ACK original event order differs",
        )?;
    }
    Ok(())
}
