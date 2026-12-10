// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use weneed_reality_server_flight::CancellationToken;
use weneed_transport_core::{
    PacketAckCapability, PacketAckScope, PacketDelivery, PacketReady, PacketSendError,
};

use crate::xhttp_packet_request::{
    PacketParentPool, PacketRequestBuildError, PacketRequestPlanner, PacketRequestRandom,
    PacketRequestTemplate, PlannedPacketHttpDriver,
};
use crate::xhttp_packet_up::{
    PacketDriveError, PacketHttpAttemptDriver, PacketRetryWait, PacketRetryWaitError,
    drive_packet_up,
};

const RETRY_CANCELLATION_POLL: Duration = Duration::from_millis(20);

/// ACK evidence shared only by one homogeneous peer/config generation.
///
/// Physical HTTP-parent replacement does not create a new generation. A future
/// XMUX owner must create a new value when origin, policy, or backend generation
/// changes; this prevents positive evidence from leaking across mixed peers.
#[derive(Clone)]
pub struct PacketAckPeerGeneration {
    scope: Arc<PacketAckScope>,
}

impl PacketAckPeerGeneration {
    #[must_use]
    pub fn without_exact_ack() -> Self {
        Self {
            scope: Arc::new(PacketAckScope::without_exact_ack()),
        }
    }

    #[must_use]
    pub fn new() -> Self {
        Self {
            scope: Arc::new(PacketAckScope::new()),
        }
    }

    #[must_use]
    pub fn capability(&self) -> PacketAckCapability {
        self.scope.capability()
    }

    #[must_use]
    pub fn same_generation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.scope, &other.scope)
    }

    fn scope(&self) -> Arc<PacketAckScope> {
        Arc::clone(&self.scope)
    }
}

impl Default for PacketAckPeerGeneration {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for PacketAckPeerGeneration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketAckPeerGeneration")
            .field("capability", &self.capability())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketUpSessionPhase {
    Open,
    Failed,
    Closed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketUpSessionFailure {
    SequenceExhausted,
    OperationAbandoned(u64),
    Delivery(PacketDriveError),
    AccountingInvariant,
    StatePoisoned,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketUpSessionError {
    Closed,
    Failed(PacketUpSessionFailure),
    SequenceExhausted,
}

impl fmt::Display for PacketUpSessionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => formatter.write_str("packet-up session is closed"),
            Self::Failed(reason) => write!(formatter, "packet-up session failed: {reason:?}"),
            Self::SequenceExhausted => {
                formatter.write_str("packet-up session sequence is exhausted")
            }
        }
    }
}

impl Error for PacketUpSessionError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketUpSessionStatus {
    phase: PacketUpSessionPhase,
    failure: Option<PacketUpSessionFailure>,
    next_sequence: u64,
    in_flight: usize,
}

impl PacketUpSessionStatus {
    #[must_use]
    pub const fn phase(self) -> PacketUpSessionPhase {
        self.phase
    }

    #[must_use]
    pub const fn failure(self) -> Option<PacketUpSessionFailure> {
        self.failure
    }

    #[must_use]
    pub const fn next_sequence(self) -> u64 {
        self.next_sequence
    }

    #[must_use]
    pub const fn in_flight(self) -> usize {
        self.in_flight
    }
}

struct PacketUpSessionState {
    phase: PacketUpSessionPhase,
    failure: Option<PacketUpSessionFailure>,
    next_sequence: u64,
    in_flight: usize,
}

struct PacketUpSessionInner {
    template: Arc<PacketRequestTemplate>,
    session_id: Arc<str>,
    peer: PacketAckPeerGeneration,
    cancellation: CancellationToken,
    state: Mutex<PacketUpSessionState>,
}

impl PacketUpSessionInner {
    fn lock_state(&self) -> MutexGuard<'_, PacketUpSessionState> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                self.cancellation.cancel();
                let mut state = poisoned.into_inner();
                if state.phase == PacketUpSessionPhase::Open {
                    state.phase = PacketUpSessionPhase::Failed;
                    state.failure = Some(PacketUpSessionFailure::StatePoisoned);
                }
                state
            }
        }
    }

    fn fail_if_open(state: &mut PacketUpSessionState, failure: PacketUpSessionFailure) -> bool {
        if state.phase != PacketUpSessionPhase::Open {
            return false;
        }
        state.phase = PacketUpSessionPhase::Failed;
        state.failure = Some(failure);
        true
    }

    fn finish_operation(&self, failure: Option<PacketUpSessionFailure>) {
        let mut state = self.lock_state();
        let mut cancel = false;
        if state.in_flight == 0 {
            cancel |= Self::fail_if_open(&mut state, PacketUpSessionFailure::AccountingInvariant);
        } else {
            state.in_flight -= 1;
        }
        if let Some(failure) = failure {
            cancel |= Self::fail_if_open(&mut state, failure);
        }
        drop(state);
        if cancel {
            self.cancellation.cancel();
        }
    }

    fn may_start_operation(&self) -> bool {
        self.lock_state().phase == PacketUpSessionPhase::Open
    }
}

/// One logical packet-up stream with a stable session ID and ordered sequence
/// allocator. Clones refer to the same logical stream.
///
/// Every reserved sequence must complete successfully. A failed or abandoned
/// operation fails the whole logical stream, because allowing later sequences
/// to continue would leave the server waiting forever for a permanent gap.
#[derive(Clone)]
pub struct PacketUpSession {
    inner: Arc<PacketUpSessionInner>,
}

impl PacketUpSession {
    /// Creates a logical session and samples its identifier exactly once.
    ///
    /// # Errors
    ///
    /// Returns request-policy, entropy, allocation, or placement errors while
    /// constructing the stable session identifier.
    pub fn new<R: PacketRequestRandom>(
        template: Arc<PacketRequestTemplate>,
        peer: PacketAckPeerGeneration,
        random: &mut R,
    ) -> Result<Self, PacketRequestBuildError> {
        let session_id: Arc<str> = Arc::from(template.generate_session_id(random)?);
        Ok(Self {
            inner: Arc::new(PacketUpSessionInner {
                template,
                session_id,
                peer,
                cancellation: CancellationToken::new(),
                state: Mutex::new(PacketUpSessionState {
                    phase: PacketUpSessionPhase::Open,
                    failure: None,
                    next_sequence: 0,
                    in_flight: 0,
                }),
            }),
        })
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.inner.session_id
    }

    #[must_use]
    pub fn peer_generation(&self) -> PacketAckPeerGeneration {
        self.inner.peer.clone()
    }

    #[must_use]
    pub fn cancellation(&self) -> CancellationToken {
        self.inner.cancellation.clone()
    }

    #[must_use]
    pub fn status(&self) -> PacketUpSessionStatus {
        let state = self.inner.lock_state();
        PacketUpSessionStatus {
            phase: state.phase,
            failure: state.failure,
            next_sequence: state.next_sequence,
            in_flight: state.in_flight,
        }
    }

    /// Reserves the next sequence and freezes retry permission for one payload.
    ///
    /// # Errors
    ///
    /// Rejects closed, failed, or sequence-exhausted logical sessions.
    pub fn reserve(&self, payload: Vec<u8>) -> Result<PacketUpOperation, PacketUpSessionError> {
        let mut state = self.inner.lock_state();
        match state.phase {
            PacketUpSessionPhase::Open => {}
            PacketUpSessionPhase::Closed => return Err(PacketUpSessionError::Closed),
            PacketUpSessionPhase::Failed => {
                return Err(PacketUpSessionError::Failed(
                    state
                        .failure
                        .unwrap_or(PacketUpSessionFailure::AccountingInvariant),
                ));
            }
        }
        if state.next_sequence == u64::MAX {
            PacketUpSessionInner::fail_if_open(
                &mut state,
                PacketUpSessionFailure::SequenceExhausted,
            );
            drop(state);
            self.inner.cancellation.cancel();
            return Err(PacketUpSessionError::SequenceExhausted);
        }
        let Some(in_flight) = state.in_flight.checked_add(1) else {
            PacketUpSessionInner::fail_if_open(
                &mut state,
                PacketUpSessionFailure::AccountingInvariant,
            );
            drop(state);
            self.inner.cancellation.cancel();
            return Err(PacketUpSessionError::Failed(
                PacketUpSessionFailure::AccountingInvariant,
            ));
        };
        let sequence = state.next_sequence;
        state.next_sequence += 1;
        state.in_flight = in_flight;
        drop(state);

        let packet = match PacketReady::new(self.inner.peer.scope(), sequence, payload) {
            Ok(packet) => packet,
            Err(PacketSendError::SequenceExhausted) => {
                self.inner
                    .finish_operation(Some(PacketUpSessionFailure::SequenceExhausted));
                return Err(PacketUpSessionError::SequenceExhausted);
            }
            Err(_) => {
                self.inner
                    .finish_operation(Some(PacketUpSessionFailure::AccountingInvariant));
                return Err(PacketUpSessionError::Failed(
                    PacketUpSessionFailure::AccountingInvariant,
                ));
            }
        };
        Ok(PacketUpOperation {
            session: Arc::clone(&self.inner),
            sequence,
            packet: Some(packet),
            completed: false,
        })
    }

    /// Prevents new operations and signals cancellation to retry waits.
    pub fn close(&self) {
        let mut state = self.inner.lock_state();
        if state.phase == PacketUpSessionPhase::Open {
            state.phase = PacketUpSessionPhase::Closed;
        }
        drop(state);
        self.inner.cancellation.cancel();
    }
}

impl fmt::Debug for PacketUpSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketUpSession")
            .field("session_id", &self.session_id())
            .field("status", &self.status())
            .field("peer", &self.inner.peer)
            .finish()
    }
}

/// One reserved packet sequence. Dropping it before delivery fails the owning
/// logical session so that later packets cannot hide a permanent sequence gap.
pub struct PacketUpOperation {
    session: Arc<PacketUpSessionInner>,
    sequence: u64,
    packet: Option<PacketReady>,
    completed: bool,
}

impl PacketUpOperation {
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session.session_id
    }

    /// Uses the reserved operation's original session and request template.
    pub fn request_planner<R>(&self, random: R) -> PacketRequestPlanner<R> {
        PacketRequestPlanner::new(
            (*self.session.template).clone(),
            &*self.session.session_id,
            random,
        )
    }

    /// Drives this operation through the immutable request planner and a
    /// caller-owned parent pool. Borrowing both values preserves their state for
    /// later operations instead of consuming a reusable HTTP parent.
    ///
    /// # Errors
    ///
    /// Returns the exact bounded packet-drive failure. Any error also fails the
    /// owning logical session and signals its cancellation token.
    pub fn drive_planned<R, P>(
        self,
        random: &mut R,
        pool: &mut P,
    ) -> Result<PacketDelivery, PacketDriveError>
    where
        R: PacketRequestRandom,
        P: PacketParentPool,
    {
        let cancellation = self.session.cancellation.clone();
        let mut driver = PlannedPacketHttpDriver::from_planner(self.request_planner(random), pool);
        let mut waiter = PacketSessionRetryWait { cancellation };
        self.drive_with(&mut driver, &mut waiter)
    }

    fn drive_with<D, W>(
        self,
        driver: &mut D,
        waiter: &mut W,
    ) -> Result<PacketDelivery, PacketDriveError>
    where
        D: PacketHttpAttemptDriver,
        W: PacketRetryWait,
    {
        let (guard, packet) = self.begin_drive()?;
        guard.finish_drive(drive_packet_up(packet, driver, waiter))
    }

    /// Transfers the pure packet state while retaining its completion owner.
    /// The guard must stay alive until the executor reports one terminal result.
    ///
    /// # Errors
    ///
    /// Returns `PacketDriveError` if validation, state transition, or transport execution fails.
    pub fn begin_drive(
        mut self,
    ) -> Result<(PacketUpDriveGuard, PacketReady), PacketDriveError> {
        if !self.session.may_start_operation() {
            self.session.finish_operation(None);
            self.completed = true;
            return Err(PacketDriveError::Send(PacketSendError::Terminal(
                weneed_transport_core::PacketTerminalFailure::Cancelled,
            )));
        }
        let Some(packet) = self.packet.take() else {
            self.session
                .finish_operation(Some(PacketUpSessionFailure::AccountingInvariant));
            self.completed = true;
            return Err(PacketDriveError::Send(PacketSendError::Terminal(
                weneed_transport_core::PacketTerminalFailure::LocalConstruction,
            )));
        };
        Ok((PacketUpDriveGuard { operation: self }, packet))
    }
}

/// Keeps the reserved sequence accountable while its executor may be suspended.
/// Dropping this guard before completion drops the original operation and
/// preserves its session-failing `OperationAbandoned` behavior.
#[must_use = "a packet drive guard must complete or abandon its reserved operation"]
#[derive(Debug)]
pub struct PacketUpDriveGuard {
    operation: PacketUpOperation,
}

impl PacketUpDriveGuard {
    /// # Errors
    ///
    /// Returns `PacketDriveError` if validation, state transition, or transport execution fails.
    pub fn finish_drive(
        mut self,
        result: Result<PacketDelivery, PacketDriveError>,
    ) -> Result<PacketDelivery, PacketDriveError> {
        if result.is_ok_and(|delivery| delivery.sequence() != self.operation.sequence) {
            self.operation
                .session
                .finish_operation(Some(PacketUpSessionFailure::AccountingInvariant));
            self.operation.completed = true;
            return Err(PacketDriveError::Send(PacketSendError::Terminal(
                weneed_transport_core::PacketTerminalFailure::LocalConstruction,
            )));
        }
        let failure = result.err().map(PacketUpSessionFailure::Delivery);
        self.operation.session.finish_operation(failure);
        self.operation.completed = true;
        result
    }
}

impl fmt::Debug for PacketUpOperation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketUpOperation")
            .field("session_id", &self.session_id())
            .field("sequence", &self.sequence)
            .field("completed", &self.completed)
            .finish_non_exhaustive()
    }
}

impl Drop for PacketUpOperation {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.session
            .finish_operation(Some(PacketUpSessionFailure::OperationAbandoned(
                self.sequence,
            )));
        self.completed = true;
    }
}

struct PacketSessionRetryWait {
    cancellation: CancellationToken,
}

impl PacketRetryWait for PacketSessionRetryWait {
    fn wait(&mut self, delay: Duration) -> Result<(), PacketRetryWaitError> {
        let Some(deadline) = Instant::now().checked_add(delay) else {
            return Err(PacketRetryWaitError::Cancelled);
        };
        loop {
            if self.cancellation.is_cancelled() {
                return Err(PacketRetryWaitError::Cancelled);
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(());
            }
            thread::sleep(
                deadline
                    .saturating_duration_since(now)
                    .min(RETRY_CANCELLATION_POLL),
            );
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/xhttp_packet_session_tests.rs"]
mod tests;
