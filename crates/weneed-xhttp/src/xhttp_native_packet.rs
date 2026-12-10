// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Shared native execution of the existing Packet/XMUX operation and R4 decisions.
//! Physical adapters never choose retry, capability, ACK or abandonment outcomes.
use crate::xhttp_packet_request::{
    PacketCommittedOutcome, PacketHttpRequest, PacketPreflightFailure, PacketRequestPlanner,
    SystemPacketRequestRandom,
};
use crate::xhttp_packet_up::{
    PacketDriveError, PacketHttpAttemptOutcome, PacketRetryWaitError, complete_packet_http_attempt,
};
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::xhttp_xmux::{H2XmuxOperationError, H2XmuxPacketUpOperation};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use weneed_transport_core::{
    PacketDelivery, PacketDeliveryMode, PacketParent, PacketProgress, PacketReady, PacketSendError,
    PacketTerminalFailure,
};

/// The identity factory preserves each transport's existing diagnostic type.
/// It does not decide delivery, retries, capability or completion.
pub trait NativePacketObserver: Send + Sync {
    type Identity: Send + 'static;
    fn identity(&self, sequence: u64, attempt: u8) -> Self::Identity;
}

/// Lazy physical I/O only. XMUX still owns logical selection and request budgets.
pub trait NativePacketPool: Clone + Send + Sync + 'static {
    type Identity: Send + 'static;
    type Lease: NativePacketLease;
    fn acquire(
        &self,
        parent: PacketParent,
        cancellation: XhttpRequestCancellation,
        outer_deadline: Option<Instant>,
        identity: Self::Identity,
    ) -> impl Future<Output = Result<Self::Lease, PacketPreflightFailure>> + Send;
}

/// Stage keeps the original uncommitted boundary and transfers one lease.
pub trait NativePacketLease: Send + 'static {
    type Exchange: NativePacketExchange;
    /// # Errors
    ///
    /// Returns `PacketPreflightFailure` if validation, state transition, or transport execution fails.
    fn stage_packet(
        self,
        request: PacketHttpRequest,
    ) -> Result<Self::Exchange, PacketPreflightFailure>;
}

/// Called only after the shared submission guard accepts the commit boundary.
pub trait NativePacketExchange: Send + 'static {
    fn commit(self) -> impl Future<Output = PacketCommittedOutcome> + Send;
}

/// Linearizes caller abandonment with the owned operation's commit boundary.
/// The callback must be short and must never perform I/O or await.
pub trait NativePacketSubmission: Send + Sync {
    fn try_commit(&self) -> bool;
}

/// Explicit owner counters; none depend on the currently polling thread.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NativePacketMetrics {
    pub attempts: u64,
    pub retries: u64,
    pub exact_acked: u64,
    pub unconfirmed_deliveries: u64,
    pub failed_operations: u64,
    pub active_operations: u64,
}

pub struct OperationObservation {
    metrics: Arc<Mutex<NativePacketMetrics>>,
    finished: bool,
}

impl OperationObservation {
    pub fn begin(metrics: Arc<Mutex<NativePacketMetrics>>) -> Self {
        let observation = Self {
            metrics,
            finished: false,
        };
        observation.lock().active_operations += 1;
        observation
    }

    fn lock(&self) -> MutexGuard<'_, NativePacketMetrics> {
        self.metrics
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn attempt(&self, attempt: u8) {
        let mut metrics = self.lock();
        metrics.attempts += 1;
        metrics.retries += u64::from(attempt > 1);
    }

    fn delivered(&self, delivery: PacketDelivery) {
        let mut metrics = self.lock();
        match delivery.mode() {
            PacketDeliveryMode::ExactAck => metrics.exact_acked += 1,
            PacketDeliveryMode::LegacyWithoutAck => metrics.unconfirmed_deliveries += 1,
        }
    }

    pub fn finish(&mut self, failed: bool) {
        {
            let mut metrics = self.lock();
            metrics.failed_operations += u64::from(failed);
            debug_assert!(metrics.active_operations > 0);
            metrics.active_operations -= 1;
        }
        self.finished = true;
    }
}

impl Drop for OperationObservation {
    fn drop(&mut self) {
        if !self.finished {
            self.finish(true);
        }
    }
}

#[allow(
    clippy::manual_async_fn,
    reason = "Explicit Send contract is checked on the generic future; existing boxed job owns the codec"
)]
/// # Errors
///
/// Returns `H2XmuxOperationError` if validation, state transition, or transport execution fails.
pub fn drive_operation_observed<P, O>(
    operation: H2XmuxPacketUpOperation<P>,
    cancellation: XhttpRequestCancellation,
    outer_deadline: Option<Instant>,
    metrics: Arc<Mutex<NativePacketMetrics>>,
    submitted: Option<Arc<dyn NativePacketSubmission>>,
    observer: O,
) -> impl Future<Output = Result<PacketDelivery, H2XmuxOperationError>> + Send
where
    P: NativePacketPool,
    O: NativePacketObserver<Identity = P::Identity>,
{
    async move {
        let mut observation = OperationObservation::begin(metrics);
        let result = async {
            let (xmux_guard, operation) = operation.begin_async(&cancellation).await?;
            let pool = xmux_guard
                .pool_handle()
                .with_pool(|pool| pool.clone())
                .map_err(H2XmuxOperationError::Xmux)?;
            let mut planner = operation.request_planner(SystemPacketRequestRandom::new());
            let (packet_guard, packet) = operation
                .begin_drive()
                .map_err(H2XmuxOperationError::Drive)?;
            let result = Box::pin(drive_ready(
                packet,
                &mut planner,
                DriveReadyContext {
                    pool: &pool,
                    cancellation: &cancellation,
                    outer_deadline,
                    observation: &observation,
                    submitted: submitted.as_deref(),
                    observer: &observer,
                },
            ))
            .await;
            xmux_guard.finish(packet_guard.finish_drive(result))
        }
        .await;
        observation.finish(result.is_err());
        result
    }
}

struct DriveReadyContext<'a, P, O> {
    pool: &'a P,
    cancellation: &'a XhttpRequestCancellation,
    outer_deadline: Option<Instant>,
    observation: &'a OperationObservation,
    submitted: Option<&'a dyn NativePacketSubmission>,
    observer: &'a O,
}

async fn drive_ready<P, O>(
    mut packet: PacketReady,
    planner: &mut PacketRequestPlanner<SystemPacketRequestRandom>,
    context: DriveReadyContext<'_, P, O>,
) -> Result<PacketDelivery, PacketDriveError>
where
    P: NativePacketPool,
    O: NativePacketObserver<Identity = P::Identity>,
{
    let DriveReadyContext {
        pool,
        cancellation,
        outer_deadline,
        observation,
        submitted,
        observer,
    } = context;
    loop {
        let (in_flight, attempt) = packet.begin();
        observation.attempt(attempt.attempt());
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        let mut test_attempt = None;
        let outcome = match planner.bind_request(&attempt) {
            Ok(request) => {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                {
                    test_attempt =
                        crate::h2_packet_submission_test_probe::begin(&request, attempt.attempt());
                }
                let identity = observer.identity(attempt.sequence(), attempt.attempt());
                match pool
                    .acquire(
                        request.parent(),
                        cancellation.clone(),
                        outer_deadline,
                        identity,
                    )
                    .await
                {
                    Ok(lease) => match lease.stage_packet(request) {
                        Ok(exchange) => {
                            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                            if let Some(test) = &test_attempt {
                                test.staged(true);
                            }
                            let commit_accepted =
                                submitted.is_none_or(NativePacketSubmission::try_commit);
                            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                            if let Some(test) = &test_attempt {
                                test.committed(submitted.is_some(), commit_accepted);
                            }
                            if commit_accepted {
                                map_committed(exchange.commit().await)
                            } else {
                                PacketHttpAttemptOutcome::Terminal(PacketTerminalFailure::Cancelled)
                            }
                        }
                        Err(error) => {
                            #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                            if let Some(test) = &test_attempt {
                                test.staged(false);
                            }
                            map_preflight(error)
                        }
                    },
                    Err(error) => map_preflight(error),
                }
            }
            Err(_) => PacketHttpAttemptOutcome::Terminal(PacketTerminalFailure::LocalConstruction),
        };
        // The in-flight state never leaves this owner. Cancelling or dropping
        // it cannot dispatch a completion into a later operation/attempt.
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        if let Some(test) = &test_attempt {
            test.outcome(&outcome);
        }
        match complete_packet_http_attempt(in_flight, outcome) {
            PacketProgress::Delivered(delivery) => {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(test) = &test_attempt {
                    test.delivered(delivery);
                }
                observation.delivered(delivery);
                return Ok(delivery);
            }
            PacketProgress::Retry {
                packet: retry,
                after,
                cause,
            } => {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(test) = &test_attempt {
                    test.retry(cause, after);
                }
                #[cfg(not(all(any(test, feature = "test-support"), feature = "experimental-h2-async")))]
                let _ = cause;
                wait_for_retry(after, cancellation, outer_deadline).await?;
                packet = retry;
            }
            PacketProgress::Failed(error) => {
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                if let Some(test) = &test_attempt {
                    test.failed(error);
                }
                return Err(PacketDriveError::Send(error));
            }
        }
    }
}

fn map_preflight(error: PacketPreflightFailure) -> PacketHttpAttemptOutcome {
    match error {
        PacketPreflightFailure::Unavailable => PacketHttpAttemptOutcome::PreflightUnavailable,
        PacketPreflightFailure::Cancelled => {
            PacketHttpAttemptOutcome::Terminal(PacketTerminalFailure::Cancelled)
        }
        PacketPreflightFailure::LocalConstruction => {
            PacketHttpAttemptOutcome::Terminal(PacketTerminalFailure::LocalConstruction)
        }
    }
}

fn map_committed(outcome: PacketCommittedOutcome) -> PacketHttpAttemptOutcome {
    match outcome {
        PacketCommittedOutcome::Response { status, ack } => {
            PacketHttpAttemptOutcome::Response { status, ack }
        }
        PacketCommittedOutcome::Ambiguous(reason) => PacketHttpAttemptOutcome::Ambiguous(reason),
        PacketCommittedOutcome::Terminal(reason) => PacketHttpAttemptOutcome::Terminal(reason),
    }
}

/// # Errors
///
/// Returns `PacketDriveError` if validation, state transition, or transport execution fails.
pub async fn wait_for_retry(
    after: Duration,
    cancellation: &XhttpRequestCancellation,
    outer_deadline: Option<Instant>,
) -> Result<(), PacketDriveError> {
    let deadline = Instant::now().checked_add(after).ok_or({
        PacketDriveError::Send(PacketSendError::Terminal(
            PacketTerminalFailure::LocalConstruction,
        ))
    })?;
    tokio::select! {
        biased;
        () = cancellation.cancelled() => Err(PacketDriveError::Wait(PacketRetryWaitError::Cancelled)),
        () = wait_for_deadline(outer_deadline) => Err(PacketDriveError::Wait(PacketRetryWaitError::DeadlineExceeded)),
        () = tokio::time::sleep_until(deadline.into()) => Ok(()),
    }
}

async fn wait_for_deadline(deadline: Option<Instant>) {
    if let Some(deadline) = deadline {
        tokio::time::sleep_until(deadline.into()).await;
    } else {
        std::future::pending::<()>().await;
    }
}
