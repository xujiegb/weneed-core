// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::sync::Arc;

use weneed_transport_core::{
    PacketAckCapability, PacketAckScope, PacketDeliveryMode, PacketParent, PacketRetryCause,
};

use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
struct AttemptRecord {
    sequence: u64,
    payload: Vec<u8>,
    digest: [u8; 32],
    expected_ack: Vec<u8>,
    attempt: u8,
    parent: PacketParent,
    write_timeout: Duration,
    response_timeout: Duration,
}

struct FakeDriver {
    outcomes: VecDeque<PacketHttpAttemptOutcome>,
    attempts: Vec<AttemptRecord>,
}

impl FakeDriver {
    fn new(outcomes: impl IntoIterator<Item = PacketHttpAttemptOutcome>) -> Self {
        Self {
            outcomes: outcomes.into_iter().collect(),
            attempts: Vec::new(),
        }
    }
}

impl PacketHttpAttemptDriver for FakeDriver {
    fn execute(&mut self, attempt: &PacketAttempt) -> PacketHttpAttemptOutcome {
        self.attempts.push(AttemptRecord {
            sequence: attempt.sequence(),
            payload: attempt.payload().to_vec(),
            digest: *attempt.digest(),
            expected_ack: attempt.expected_ack().to_vec(),
            attempt: attempt.attempt(),
            parent: attempt.parent(),
            write_timeout: attempt.write_timeout(),
            response_timeout: attempt.response_timeout(),
        });
        self.outcomes
            .pop_front()
            .expect("fake driver must provide one result per attempt")
    }
}

#[derive(Default)]
struct FakeWaiter {
    waits: Vec<Duration>,
    cancel_next: bool,
}

impl PacketRetryWait for FakeWaiter {
    fn wait(&mut self, delay: Duration) -> Result<(), PacketRetryWaitError> {
        self.waits.push(delay);
        if self.cancel_next {
            self.cancel_next = false;
            return Err(PacketRetryWaitError::Cancelled);
        }
        Ok(())
    }
}

fn packet(scope: Arc<PacketAckScope>, sequence: u64) -> PacketReady {
    PacketReady::new(scope, sequence, b"payload".to_vec()).unwrap()
}

fn exact_ack(sequence: u64) -> PacketHttpAttemptOutcome {
    PacketHttpAttemptOutcome::Response {
        status: 200,
        ack: PacketHttpAck::Value(sequence.to_string().into_bytes()),
    }
}

fn prove_capability(scope: &Arc<PacketAckScope>) {
    let mut driver = FakeDriver::new([exact_ack(0)]);
    let delivery = drive_packet_up(
        packet(Arc::clone(scope), 0),
        &mut driver,
        &mut FakeWaiter::default(),
    )
    .unwrap();
    assert_eq!(delivery.mode(), PacketDeliveryMode::ExactAck);
    assert_eq!(scope.capability(), PacketAckCapability::Supported);
}

#[test]
fn exact_ack_delivers_without_waiting() {
    let scope = Arc::new(PacketAckScope::new());
    let mut driver = FakeDriver::new([exact_ack(7)]);
    let mut waiter = FakeWaiter::default();

    let delivery = drive_packet_up(packet(scope, 7), &mut driver, &mut waiter).unwrap();

    assert_eq!(delivery.sequence(), 7);
    assert_eq!(delivery.mode(), PacketDeliveryMode::ExactAck);
    assert_eq!(driver.attempts.len(), 1);
    assert_eq!(driver.attempts[0].parent, PacketParent::Existing);
    assert_eq!(waiter.waits, [] as [std::time::Duration; 0]);
}

#[test]
fn completion_adapter_preserves_duplicate_ack_revocation_for_pending_operations() {
    let scope = Arc::new(PacketAckScope::new());
    prove_capability(&scope);
    let (invalid, _) = packet(Arc::clone(&scope), 1).begin();
    let (pending, _) = packet(Arc::clone(&scope), 2).begin();

    assert!(matches!(
        complete_packet_http_attempt(
            invalid,
            PacketHttpAttemptOutcome::Response {
                status: 200,
                ack: PacketHttpAck::Multiple,
            },
        ),
        PacketProgress::Failed(PacketSendError::MultipleAckHeaders)
    ));
    assert_eq!(scope.capability(), PacketAckCapability::LegacyOrMixed);
    assert!(matches!(
        complete_packet_http_attempt(
            pending,
            PacketHttpAttemptOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost),
        ),
        PacketProgress::Failed(PacketSendError::CapabilityRevoked(
            AmbiguousPacketFailure::ConnectionLost
        ))
    ));
}

#[cfg(feature = "experimental-h1-async")]
#[test]
fn experimental_metrics_distinguish_real_retry_ack_and_unconfirmed_outcomes() {
    let _ = take_packet_attempt_metrics();
    let scope = Arc::new(PacketAckScope::new());
    prove_capability(&scope);
    let _ = take_packet_attempt_metrics();
    let mut driver = FakeDriver::new([
        PacketHttpAttemptOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost),
        exact_ack(1),
    ]);
    drive_packet_up(packet(scope, 1), &mut driver, &mut FakeWaiter::default()).unwrap();
    assert_eq!(
        take_packet_attempt_metrics(),
        PacketAttemptMetrics {
            attempts: 2,
            retries: 1,
            exact_acked: 1,
            ..PacketAttemptMetrics::default()
        }
    );
    assert_eq!(
        take_packet_attempt_metrics(),
        PacketAttemptMetrics::default()
    );

    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::Response {
        status: 200,
        ack: PacketHttpAck::Missing,
    }]);
    drive_packet_up(
        packet(Arc::new(PacketAckScope::new()), 0),
        &mut driver,
        &mut FakeWaiter::default(),
    )
    .unwrap();
    assert_eq!(
        take_packet_attempt_metrics(),
        PacketAttemptMetrics {
            attempts: 1,
            unconfirmed_deliveries: 1,
            ..PacketAttemptMetrics::default()
        }
    );
    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::Ambiguous(
        AmbiguousPacketFailure::Transport,
    )]);
    assert!(
        drive_packet_up(
            packet(Arc::new(PacketAckScope::new()), 0),
            &mut driver,
            &mut FakeWaiter::default()
        )
        .is_err()
    );
    assert_eq!(
        take_packet_attempt_metrics(),
        PacketAttemptMetrics {
            attempts: 1,
            failed_operations: 1,
            ..PacketAttemptMetrics::default()
        }
    );
    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::PreflightUnavailable]);
    let mut waiter = FakeWaiter {
        cancel_next: true,
        ..FakeWaiter::default()
    };
    assert!(
        drive_packet_up(
            packet(Arc::new(PacketAckScope::new()), 0),
            &mut driver,
            &mut waiter
        )
        .is_err()
    );
    assert_eq!(
        take_packet_attempt_metrics(),
        PacketAttemptMetrics {
            attempts: 1,
            failed_operations: 1,
            ..PacketAttemptMetrics::default()
        }
    );
}

#[test]
fn missing_ack_keeps_legacy_one_shot_behavior() {
    let scope = Arc::new(PacketAckScope::new());
    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::Response {
        status: 200,
        ack: PacketHttpAck::Missing,
    }]);

    let delivery = drive_packet_up(
        packet(Arc::clone(&scope), 1),
        &mut driver,
        &mut FakeWaiter::default(),
    )
    .unwrap();

    assert_eq!(delivery.mode(), PacketDeliveryMode::LegacyWithoutAck);
    assert_eq!(scope.capability(), PacketAckCapability::LegacyOrMixed);
    assert_eq!(driver.attempts.len(), 1);
}

#[test]
fn ambiguous_failure_retries_only_after_exact_capability_evidence() {
    let scope = Arc::new(PacketAckScope::new());
    prove_capability(&scope);
    let mut driver = FakeDriver::new([
        PacketHttpAttemptOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost),
        exact_ack(1),
    ]);
    let mut waiter = FakeWaiter::default();

    let delivery =
        drive_packet_up(packet(Arc::clone(&scope), 1), &mut driver, &mut waiter).unwrap();

    assert_eq!(delivery.mode(), PacketDeliveryMode::ExactAck);
    assert_eq!(driver.attempts.len(), 2);
    assert_eq!(driver.attempts[0].parent, PacketParent::Existing);
    assert_eq!(driver.attempts[1].parent, PacketParent::Fresh);
    assert_eq!(driver.attempts[0].attempt, 1);
    assert_eq!(driver.attempts[1].attempt, 2);
    assert_eq!(driver.attempts[0].sequence, driver.attempts[1].sequence);
    assert_eq!(driver.attempts[0].payload, driver.attempts[1].payload);
    assert_eq!(driver.attempts[0].digest, driver.attempts[1].digest);
    assert_eq!(
        driver.attempts[0].expected_ack,
        driver.attempts[1].expected_ack
    );
    assert_eq!(
        driver.attempts[0].write_timeout,
        driver.attempts[1].write_timeout
    );
    assert_eq!(
        driver.attempts[0].response_timeout,
        driver.attempts[1].response_timeout
    );
    assert_eq!(waiter.waits, vec![Duration::from_millis(200)]);
}

#[test]
fn ambiguous_failure_without_capability_is_terminal() {
    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::Ambiguous(
        AmbiguousPacketFailure::Transport,
    )]);
    let mut waiter = FakeWaiter::default();

    let error = drive_packet_up(
        packet(Arc::new(PacketAckScope::new()), 0),
        &mut driver,
        &mut waiter,
    )
    .unwrap_err();

    assert_eq!(
        error,
        PacketDriveError::Send(PacketSendError::AmbiguousWithoutCapability(
            AmbiguousPacketFailure::Transport
        ))
    );
    assert_eq!(driver.attempts.len(), 1);
    assert_eq!(waiter.waits, [] as [std::time::Duration; 0]);
}

#[test]
fn capability_downgrade_revokes_an_earlier_retry_snapshot() {
    let scope = Arc::new(PacketAckScope::new());
    prove_capability(&scope);
    let pending = packet(Arc::clone(&scope), 2);

    let mut legacy_driver = FakeDriver::new([PacketHttpAttemptOutcome::Response {
        status: 200,
        ack: PacketHttpAck::Missing,
    }]);
    drive_packet_up(
        packet(Arc::clone(&scope), 1),
        &mut legacy_driver,
        &mut FakeWaiter::default(),
    )
    .unwrap();
    assert_eq!(scope.capability(), PacketAckCapability::LegacyOrMixed);

    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::Ambiguous(
        AmbiguousPacketFailure::ConnectionLost,
    )]);
    let mut waiter = FakeWaiter::default();
    let error = drive_packet_up(pending, &mut driver, &mut waiter).unwrap_err();

    assert_eq!(
        error,
        PacketDriveError::Send(PacketSendError::CapabilityRevoked(
            AmbiguousPacketFailure::ConnectionLost
        ))
    );
    assert_eq!(driver.attempts.len(), 1);
    assert_eq!(waiter.waits, [] as [std::time::Duration; 0]);
}

#[test]
fn preflight_failure_rotates_parent_without_ack_capability() {
    let mut driver =
        FakeDriver::new([PacketHttpAttemptOutcome::PreflightUnavailable, exact_ack(9)]);
    let mut waiter = FakeWaiter::default();

    let delivery = drive_packet_up(
        packet(Arc::new(PacketAckScope::new()), 9),
        &mut driver,
        &mut waiter,
    )
    .unwrap();

    assert_eq!(delivery.mode(), PacketDeliveryMode::ExactAck);
    assert_eq!(
        driver
            .attempts
            .iter()
            .map(|attempt| attempt.parent)
            .collect::<Vec<_>>(),
        vec![PacketParent::Existing, PacketParent::Fresh]
    );
    assert_eq!(waiter.waits, vec![Duration::from_millis(200)]);
}

#[test]
fn cancelled_retry_wait_does_not_execute_the_returned_attempt() {
    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::PreflightUnavailable]);
    let mut waiter = FakeWaiter {
        waits: Vec::new(),
        cancel_next: true,
    };

    let error = drive_packet_up(
        packet(Arc::new(PacketAckScope::new()), 3),
        &mut driver,
        &mut waiter,
    )
    .unwrap_err();

    assert_eq!(
        error,
        PacketDriveError::Wait(PacketRetryWaitError::Cancelled)
    );
    assert_eq!(driver.attempts.len(), 1);
    assert_eq!(waiter.waits, vec![Duration::from_millis(200)]);
}

#[test]
fn retries_are_bounded_and_every_retry_requires_a_fresh_parent() {
    let scope = Arc::new(PacketAckScope::new());
    prove_capability(&scope);
    let mut driver = FakeDriver::new([
        PacketHttpAttemptOutcome::Ambiguous(AmbiguousPacketFailure::Transport),
        PacketHttpAttemptOutcome::Ambiguous(AmbiguousPacketFailure::Transport),
        PacketHttpAttemptOutcome::Ambiguous(AmbiguousPacketFailure::Transport),
    ]);
    let mut waiter = FakeWaiter::default();

    let error = drive_packet_up(packet(scope, 1), &mut driver, &mut waiter).unwrap_err();

    assert_eq!(
        error,
        PacketDriveError::Send(PacketSendError::AttemptsExhausted(
            PacketRetryCause::Ambiguous(AmbiguousPacketFailure::Transport)
        ))
    );
    assert_eq!(
        driver
            .attempts
            .iter()
            .map(|attempt| attempt.parent)
            .collect::<Vec<_>>(),
        vec![
            PacketParent::Existing,
            PacketParent::Fresh,
            PacketParent::Fresh
        ]
    );
    assert_eq!(
        waiter.waits,
        vec![Duration::from_millis(200), Duration::from_millis(400)]
    );
}
