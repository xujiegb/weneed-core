// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::error::Error;
use std::fmt;
use std::time::Duration;

use weneed_transport_core::{
    AmbiguousPacketFailure, PacketAckHeader, PacketAttempt, PacketAttemptOutcome, PacketDelivery,
    PacketInFlight, PacketProgress, PacketReady, PacketSendError, PacketTerminalFailure,
};

/// Calling-thread packet operation counters for the explicit H1 experiment.
/// ACK-only controls use a different operation and are not counted as packets.
#[cfg(feature = "experimental-h1-async")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PacketAttemptMetrics {
    pub attempts: u64,
    pub retries: u64,
    pub exact_acked: u64,
    pub unconfirmed_deliveries: u64,
    pub failed_operations: u64,
}

#[cfg(feature = "experimental-h1-async")]
thread_local! {
    static ATTEMPT_METRICS: std::cell::Cell<PacketAttemptMetrics> = const { std::cell::Cell::new(PacketAttemptMetrics {
        attempts: 0, retries: 0, exact_acked: 0, unconfirmed_deliveries: 0, failed_operations: 0,
    }) };
}

/// Reads and resets only this calling thread's experiment counters.
///
/// A synchronous client worker brackets its complete session with this call.
/// Moving a session across threads requires collecting each worker separately;
/// these values are not endpoint-global and never imply wire delivery alone.
#[cfg(feature = "experimental-h1-async")]
#[must_use]
pub fn take_packet_attempt_metrics() -> PacketAttemptMetrics {
    ATTEMPT_METRICS.with(std::cell::Cell::take)
}

#[cfg(feature = "experimental-h1-async")]
fn observe_metrics(update: impl FnOnce(&mut PacketAttemptMetrics)) {
    ATTEMPT_METRICS.with(|cell| {
        let mut metrics = cell.get();
        update(&mut metrics);
        cell.set(metrics);
    });
}

/// Owned HTTP result for one packet-up attempt.
///
/// The HTTP adapter must report [`Self::PreflightUnavailable`] only before any
/// request byte is handed to its transport. Every later transport uncertainty
/// is [`Self::Ambiguous`]. This boundary is what keeps legacy peers from
/// receiving an unsafe duplicate POST.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacketHttpAttemptOutcome {
    Response { status: u16, ack: PacketHttpAck },
    PreflightUnavailable,
    Ambiguous(AmbiguousPacketFailure),
    Terminal(PacketTerminalFailure),
}

/// Cardinality-preserving packet ACK observation from an HTTP response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacketHttpAck {
    Missing,
    Value(Vec<u8>),
    Multiple,
}

/// Executes exactly one immutable packet attempt.
///
/// A [`weneed_transport_core::PacketParent::Fresh`] attempt must acquire a new
/// physical HTTP parent. Opening another stream on the failed parent does not
/// satisfy the contract. The driver must not retain the attempt or its
/// payload after this call returns.
pub trait PacketHttpAttemptDriver {
    fn execute(&mut self, attempt: &PacketAttempt) -> PacketHttpAttemptOutcome;
}

/// Waits between attempts without hiding cancellation from the caller.
pub trait PacketRetryWait {
    /// # Errors
    ///
    /// Returns [`PacketRetryWaitError::Cancelled`] when the owning session is
    /// cancelled before the retry delay completes, or
    /// [`PacketRetryWaitError::DeadlineExceeded`] when its outer deadline expires.
    fn wait(&mut self, delay: Duration) -> Result<(), PacketRetryWaitError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketRetryWaitError {
    Cancelled,
    DeadlineExceeded,
}

impl fmt::Display for PacketRetryWaitError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("packet retry wait was cancelled"),
            Self::DeadlineExceeded => formatter.write_str("packet retry wait deadline expired"),
        }
    }
}

impl Error for PacketRetryWaitError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketDriveError {
    Send(PacketSendError),
    Wait(PacketRetryWaitError),
}

impl fmt::Display for PacketDriveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Send(error) => write!(formatter, "packet send failed: {error}"),
            Self::Wait(error) => write!(formatter, "packet retry wait failed: {error}"),
        }
    }
}

impl Error for PacketDriveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(error) => Some(error),
            Self::Wait(error) => Some(error),
        }
    }
}

/// Applies an owned HTTP result to the sole transport-core packet state.
/// Executors must reject stale operation/attempt completions before this call.
#[must_use]
pub fn complete_packet_http_attempt(
    in_flight: PacketInFlight,
    outcome: PacketHttpAttemptOutcome,
) -> PacketProgress {
    match outcome {
        PacketHttpAttemptOutcome::Response { status, ack } => {
            let ack = match &ack {
                PacketHttpAck::Missing => PacketAckHeader::Missing,
                PacketHttpAck::Value(value) => PacketAckHeader::Value(value),
                PacketHttpAck::Multiple => PacketAckHeader::Multiple,
            };
            in_flight.complete(PacketAttemptOutcome::Response { status, ack })
        }
        PacketHttpAttemptOutcome::PreflightUnavailable => {
            in_flight.complete(PacketAttemptOutcome::PreflightUnavailable)
        }
        PacketHttpAttemptOutcome::Ambiguous(reason) => {
            in_flight.complete(PacketAttemptOutcome::Ambiguous(reason))
        }
        PacketHttpAttemptOutcome::Terminal(reason) => {
            in_flight.complete(PacketAttemptOutcome::Terminal(reason))
        }
    }
}

/// Drives one packet operation through its bounded R4 retry state machine.
///
/// This function owns no HTTP pool, clock, timer, sequence allocator, or XMUX
/// lifetime. It only preserves the state machine's operation-local ordering:
/// execute, classify, optionally wait, then execute the returned retry plan.
///
/// # Errors
///
/// Returns a typed send failure when R4 rejects or exhausts the operation, or
/// a separate wait failure when cancellation prevents the next attempt.
pub fn drive_packet_up<D, W>(
    mut packet: PacketReady,
    driver: &mut D,
    waiter: &mut W,
) -> Result<PacketDelivery, PacketDriveError>
where
    D: PacketHttpAttemptDriver,
    W: PacketRetryWait,
{
    loop {
        let (in_flight, attempt) = packet.begin();
        #[cfg(feature = "experimental-h1-async")]
        observe_metrics(|metrics| {
            metrics.attempts += 1;
            metrics.retries += u64::from(attempt.attempt() > 1);
        });
        let outcome = driver.execute(&attempt);
        let progress = complete_packet_http_attempt(in_flight, outcome);

        match progress {
            PacketProgress::Delivered(delivery) => {
                #[cfg(feature = "experimental-h1-async")]
                observe_metrics(|metrics| match delivery.mode() {
                    weneed_transport_core::PacketDeliveryMode::ExactAck => metrics.exact_acked += 1,
                    weneed_transport_core::PacketDeliveryMode::LegacyWithoutAck => {
                        metrics.unconfirmed_deliveries += 1;
                    }
                });
                return Ok(delivery);
            }
            PacketProgress::Retry {
                packet: retry,
                after,
                ..
            } => {
                if let Err(error) = waiter.wait(after) {
                    #[cfg(feature = "experimental-h1-async")]
                    observe_metrics(|metrics| {
                        metrics.failed_operations += 1;
                    });
                    return Err(PacketDriveError::Wait(error));
                }
                packet = retry;
            }
            PacketProgress::Failed(error) => {
                #[cfg(feature = "experimental-h1-async")]
                observe_metrics(|metrics| {
                    metrics.failed_operations += 1;
                });
                return Err(PacketDriveError::Send(error));
            }
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/inline/xhttp_packet_up_tests.rs"]
mod tests;
