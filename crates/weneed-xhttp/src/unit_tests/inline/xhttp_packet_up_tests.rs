// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;

use weneed_transport_core::{PacketParent, PacketRetryCause};

use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
struct AttemptRecord {
    sequence: u64,
    payload: Vec<u8>,
    digest: [u8; 32],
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

fn packet(sequence: u64) -> PacketReady {
    PacketReady::new(sequence, b"payload".to_vec()).unwrap()
}

fn ok_response() -> PacketHttpAttemptOutcome {
    PacketHttpAttemptOutcome::Response { status: 200 }
}

#[test]
fn ok_response_delivers_without_waiting() {
    let mut driver = FakeDriver::new([ok_response()]);
    let mut waiter = FakeWaiter::default();

    let delivery = drive_packet_up(packet(7), &mut driver, &mut waiter).unwrap();

    assert_eq!(delivery.sequence(), 7);
    assert_eq!(driver.attempts.len(), 1);
    assert_eq!(driver.attempts[0].parent, PacketParent::Existing);
    assert_eq!(waiter.waits, [] as [std::time::Duration; 0]);
}

#[cfg(feature = "experimental-h1-async")]
#[test]
fn experimental_metrics_distinguish_preflight_retry_delivery_and_failure_outcomes() {
    let _ = take_packet_attempt_metrics();
    let mut driver = FakeDriver::new([
        PacketHttpAttemptOutcome::PreflightUnavailable,
        ok_response(),
    ]);
    drive_packet_up(packet(1), &mut driver, &mut FakeWaiter::default()).unwrap();
    assert_eq!(
        take_packet_attempt_metrics(),
        PacketAttemptMetrics {
            attempts: 2,
            retries: 1,
            unconfirmed_deliveries: 1,
            failed_operations: 0,
        }
    );
    assert_eq!(
        take_packet_attempt_metrics(),
        PacketAttemptMetrics::default()
    );

    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::Ambiguous(
        AmbiguousPacketFailure::Transport,
    )]);
    assert!(drive_packet_up(packet(0), &mut driver, &mut FakeWaiter::default()).is_err());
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
    assert!(drive_packet_up(packet(0), &mut driver, &mut waiter).is_err());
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
fn ambiguous_failure_is_terminal_without_retry() {
    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::Ambiguous(
        AmbiguousPacketFailure::Transport,
    )]);
    let mut waiter = FakeWaiter::default();

    let error = drive_packet_up(packet(0), &mut driver, &mut waiter).unwrap_err();

    assert_eq!(
        error,
        PacketDriveError::Send(PacketSendError::Ambiguous(
            AmbiguousPacketFailure::Transport
        ))
    );
    assert_eq!(driver.attempts.len(), 1);
    assert_eq!(waiter.waits, [] as [std::time::Duration; 0]);
}

#[test]
fn preflight_failure_rotates_parent_and_reuses_attempt_identity() {
    let mut driver =
        FakeDriver::new([PacketHttpAttemptOutcome::PreflightUnavailable, ok_response()]);
    let mut waiter = FakeWaiter::default();

    let delivery = drive_packet_up(packet(9), &mut driver, &mut waiter).unwrap();

    assert_eq!(delivery.sequence(), 9);
    assert_eq!(driver.attempts.len(), 2);
    assert_eq!(driver.attempts[0].parent, PacketParent::Existing);
    assert_eq!(driver.attempts[1].parent, PacketParent::Fresh);
    assert_eq!(driver.attempts[0].attempt, 1);
    assert_eq!(driver.attempts[1].attempt, 2);
    assert_eq!(driver.attempts[0].sequence, driver.attempts[1].sequence);
    assert_eq!(driver.attempts[0].payload, driver.attempts[1].payload);
    assert_eq!(driver.attempts[0].digest, driver.attempts[1].digest);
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
fn cancelled_retry_wait_does_not_execute_the_returned_attempt() {
    let mut driver = FakeDriver::new([PacketHttpAttemptOutcome::PreflightUnavailable]);
    let mut waiter = FakeWaiter {
        waits: Vec::new(),
        cancel_next: true,
    };

    let error = drive_packet_up(packet(3), &mut driver, &mut waiter).unwrap_err();

    assert_eq!(
        error,
        PacketDriveError::Wait(PacketRetryWaitError::Cancelled)
    );
    assert_eq!(driver.attempts.len(), 1);
    assert_eq!(waiter.waits, vec![Duration::from_millis(200)]);
}

#[test]
fn preflight_retries_are_bounded_and_every_retry_requires_a_fresh_parent() {
    let mut driver = FakeDriver::new([
        PacketHttpAttemptOutcome::PreflightUnavailable,
        PacketHttpAttemptOutcome::PreflightUnavailable,
        PacketHttpAttemptOutcome::PreflightUnavailable,
    ]);
    let mut waiter = FakeWaiter::default();

    let error = drive_packet_up(packet(1), &mut driver, &mut waiter).unwrap_err();

    assert_eq!(
        error,
        PacketDriveError::Send(PacketSendError::AttemptsExhausted(
            PacketRetryCause::PreflightUnavailable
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
