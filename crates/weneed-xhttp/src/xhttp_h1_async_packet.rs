// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! H1 physical adapter for the single shared native Packet/XMUX driver.

use crate::h1_client_diagnostics::H1EstablishmentContext;
use crate::xhttp_h1_client::asynchronous::{
    AsyncH1Lease, AsyncH1PacketExchange, AsyncH1Pool, AsyncH1RequestIdentity, AsyncH1RequestRole,
};
use crate::xhttp_native_packet::{
    NativePacketExchange, NativePacketLease, NativePacketObserver, NativePacketPool,
};
pub use crate::xhttp_native_packet::{NativePacketMetrics, NativePacketSubmission};
use crate::xhttp_packet_request::{
    PacketCommittedOutcome, PacketHttpRequest, PacketPreflightFailure,
};
use crate::xhttp_request_cancellation::XhttpRequestCancellation;
use crate::xhttp_xmux::{H2XmuxOperationError, H2XmuxPacketUpOperation};
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use weneed_transport_core::{PacketDelivery, PacketParent};

struct H1PacketObserver {
    session_identity: u64,
    diagnostic: Option<Arc<H1EstablishmentContext>>,
}
impl NativePacketObserver for H1PacketObserver {
    type Identity = AsyncH1RequestIdentity;
    fn identity(&self, sequence: u64, attempt: u8) -> Self::Identity {
        AsyncH1RequestIdentity {
            diagnostic: self.diagnostic.clone(),
            session: self.session_identity,
            operation: sequence,
            attempt,
            role: AsyncH1RequestRole::Packet,
        }
    }
}
impl NativePacketPool for AsyncH1Pool {
    type Identity = AsyncH1RequestIdentity;
    type Lease = AsyncH1Lease;
    fn acquire(
        &self,
        parent: PacketParent,
        cancellation: XhttpRequestCancellation,
        outer_deadline: Option<Instant>,
        identity: Self::Identity,
    ) -> impl Future<Output = Result<Self::Lease, PacketPreflightFailure>> + Send {
        AsyncH1Pool::acquire(self, parent, cancellation, outer_deadline, identity)
    }
}
impl NativePacketLease for AsyncH1Lease {
    type Exchange = AsyncH1PacketExchange;
    fn stage_packet(
        self,
        request: PacketHttpRequest,
    ) -> Result<Self::Exchange, PacketPreflightFailure> {
        AsyncH1Lease::stage_packet(self, request)
    }
}
impl NativePacketExchange for AsyncH1PacketExchange {
    fn commit(self) -> impl Future<Output = PacketCommittedOutcome> + Send {
        AsyncH1PacketExchange::commit(self)
    }
}

/// Original H1 entry; identity, metrics and diagnostic ownership are unchanged.
///
/// # Errors
///
/// Returns `H2XmuxOperationError` if validation, state transition, or transport execution fails.
pub async fn drive_operation(
    operation: H2XmuxPacketUpOperation<AsyncH1Pool>,
    cancellation: XhttpRequestCancellation,
    outer_deadline: Option<Instant>,
    session_identity: u64,
    metrics: Arc<Mutex<NativePacketMetrics>>,
    diagnostic: Option<Arc<H1EstablishmentContext>>,
) -> Result<PacketDelivery, H2XmuxOperationError> {
    drive_operation_observed(
        operation,
        cancellation,
        outer_deadline,
        session_identity,
        metrics,
        None,
        diagnostic,
    )
    .await
}

/// Original H1 submitted-call entry; no second `PacketProgress` loop lives here.
///
/// # Errors
///
/// Returns `H2XmuxOperationError` if validation, state transition, or transport execution fails.
pub async fn drive_operation_observed(
    operation: H2XmuxPacketUpOperation<AsyncH1Pool>,
    cancellation: XhttpRequestCancellation,
    outer_deadline: Option<Instant>,
    session_identity: u64,
    metrics: Arc<Mutex<NativePacketMetrics>>,
    submitted: Option<Arc<dyn NativePacketSubmission>>,
    diagnostic: Option<Arc<H1EstablishmentContext>>,
) -> Result<PacketDelivery, H2XmuxOperationError> {
    Box::pin(crate::xhttp_native_packet::drive_operation_observed(
        operation,
        cancellation,
        outer_deadline,
        metrics,
        submitted,
        H1PacketObserver {
            session_identity,
            diagnostic,
        },
    ))
    .await
}

#[cfg(test)]
mod tests {
    use crate::xhttp_native_packet::{OperationObservation, wait_for_retry};
    use crate::xhttp_packet_up::{PacketDriveError, PacketRetryWaitError};
    use std::future::Future;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Wake, Waker};
    use std::time::Duration;
    use weneed_transport_core::{PacketProgress, PacketReady};

    use weneed_reality_server_flight::CancellationToken;
    use weneed_config_adapter::parse_native_config_json;
    use weneed_transport_core::PacketAttemptOutcome;

    use super::*;
    use crate::xhttp_packet_request::{
        PacketHeader, PacketHttpEndpoint, PacketHttpScheme, PacketRequestRandom,
        PacketRequestRandomError, PacketRequestTemplate, PacketUpSelection,
        ResolvedPacketFetchHeaders,
    };
    use crate::xhttp_packet_session::{
        PacketUpSession, PacketUpSessionFailure, PacketUpSessionPhase,
    };

    struct FixedRandom;

    impl PacketRequestRandom for FixedRandom {
        fn sample_inclusive(
            &mut self,
            from: i32,
            _to: i32,
        ) -> Result<i32, PacketRequestRandomError> {
            Ok(from)
        }

        fn tokenish_padding(&mut self, length: usize) -> Result<String, PacketRequestRandomError> {
            Ok("A".repeat(length))
        }
    }

    fn session() -> PacketUpSession {
        let core = parse_native_config_json(
            r#"{
                "general": {"schema": {"major": 1, "minor": 0}},
                "inbound": [{
                    "tag": "local",
                    "protocol": "socks",
                    "listen": {"address": "127.0.0.1", "port": 1080},
                    "settings": {"versions": ["5"], "udpRelay": false}
                }],
                "outbound": [{
                    "tag": "proxy",
                    "protocol": "vless",
                    "server": {"address": "127.0.0.1", "port": 80},
                    "settings": {"uuid": "00112233-4455-6677-8899-aabbccddeeff"},
                    "transport": {
                        "type": "xhttp",
                        "settings": {"mode": "packet-up", "padding": {"bytes": 1}}
                    },
                    "security": {"type": "none"}
                }],
                "route": {"final": "proxy"}
            }"#,
        )
        .unwrap();
        let template = PacketRequestTemplate::from_xhttp(
            core.outbounds()[0].stream().unwrap().xhttp().unwrap(),
            PacketUpSelection::Explicit,
            PacketHttpEndpoint::new(PacketHttpScheme::Http, "127.0.0.1").unwrap(),
            ResolvedPacketFetchHeaders::new(vec![
                PacketHeader::new("User-Agent", b"native-packet-owner-test".to_vec()).unwrap(),
            ])
            .unwrap(),
        )
        .unwrap();
        PacketUpSession::new(Arc::new(template), &mut FixedRandom).unwrap()
    }

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn cancelled_packet_owner_preserves_abandoned_failure_and_shared_metrics() {
        let metrics = Arc::new(Mutex::new(NativePacketMetrics::default()));
        let observation = OperationObservation::begin(Arc::clone(&metrics));
        let mut sibling = OperationObservation::begin(Arc::clone(&metrics));
        let session = session();
        let (guard, packet) = session
            .reserve(b"owned packet".to_vec())
            .unwrap()
            .begin_drive()
            .unwrap();
        let mut future = Box::pin(async move {
            std::future::pending::<()>().await;
            drop((observation, guard, packet));
        });
        let mut context = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert_eq!(metrics.lock().unwrap().active_operations, 2);

        drop(future);

        assert_eq!(session.status().in_flight(), 0);
        assert_eq!(session.status().phase(), PacketUpSessionPhase::Failed);
        assert_eq!(
            session.status().failure(),
            Some(PacketUpSessionFailure::OperationAbandoned(0))
        );
        assert!(session.cancellation().is_cancelled());
        let observed = *metrics.lock().unwrap();
        assert_eq!(observed.active_operations, 1);
        assert_eq!(observed.failed_operations, 1);
        assert_eq!(observed.attempts, 0);
        sibling.finish(false);
        drop(sibling);
        let observed = *metrics.lock().unwrap();
        assert_eq!(observed.active_operations, 0);
        assert_eq!(observed.failed_operations, 1);
    }

    #[test]
    fn registered_retry_cancel_wakes_before_the_original_r4_delay() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let _entered = runtime.enter();
        let (in_flight, _) = PacketReady::new(0, b"same".to_vec()).unwrap().begin();
        let PacketProgress::Retry { after, packet, .. } =
            in_flight.complete(PacketAttemptOutcome::PreflightUnavailable)
        else {
            panic!("preflight unavailable must produce the original R4 retry");
        };
        assert_eq!(after, Duration::from_millis(200));
        let cancellation = XhttpRequestCancellation::single(CancellationToken::new());
        let wake_count = Arc::new(WakeCount::default());
        let waker = Waker::from(Arc::clone(&wake_count));
        let mut context = Context::from_waker(&waker);
        let mut future = Box::pin(wait_for_retry(after, &cancellation, None));
        assert!(future.as_mut().poll(&mut context).is_pending());
        cancellation.first().cancel();
        assert!(wake_count.0.load(Ordering::Acquire) > 0);
        assert!(matches!(
            future.as_mut().poll(&mut context),
            std::task::Poll::Ready(Err(PacketDriveError::Wait(PacketRetryWaitError::Cancelled)))
        ));
        drop(future);
        drop(packet);
    }

    #[test]
    fn retry_deadline_is_typed_and_precancel_retains_cancellation_priority() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let cancellation = XhttpRequestCancellation::single(CancellationToken::new());
        let expired = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
        assert_eq!(
            runtime.block_on(wait_for_retry(
                Duration::from_millis(200),
                &cancellation,
                Some(expired),
            )),
            Err(PacketDriveError::Wait(
                PacketRetryWaitError::DeadlineExceeded
            ))
        );
        cancellation.first().cancel();
        assert_eq!(
            runtime.block_on(wait_for_retry(
                Duration::from_millis(200),
                &cancellation,
                Some(expired),
            )),
            Err(PacketDriveError::Wait(PacketRetryWaitError::Cancelled))
        );
    }
}
