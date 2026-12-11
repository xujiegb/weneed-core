// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::sync::Mutex;

use weneed_config_adapter::{XhttpPlan, parse_native_config_json};
use weneed_transport_core::{AmbiguousPacketFailure, PacketParent};

use super::*;
use crate::xhttp_packet_request::{
    PacketCommittedOutcome, PacketHeader, PacketHttpEndpoint, PacketHttpRequest,
    PacketHttpScheme, PacketParentLease, PacketPreflightFailure, PacketRequestRandomError,
    PacketUncommittedExchange, PacketUpSelection, ResolvedPacketFetchHeaders,
};
use crate::xhttp_packet_up::PacketHttpAttemptOutcome;

#[derive(Default)]
struct FakeRandom {
    samples: VecDeque<i32>,
}

impl FakeRandom {
    fn with_samples(samples: impl IntoIterator<Item = i32>) -> Self {
        Self {
            samples: samples.into_iter().collect(),
        }
    }
}

impl PacketRequestRandom for FakeRandom {
    fn sample_inclusive(
        &mut self,
        from: i32,
        _to: i32,
    ) -> Result<i32, PacketRequestRandomError> {
        Ok(self.samples.pop_front().unwrap_or(from))
    }

    fn tokenish_padding(
        &mut self,
        _target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        Err(PacketRequestRandomError::Unavailable)
    }
}

fn native_xhttp(settings: &str) -> XhttpPlan {
    let json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "local",
                "protocol": "socks",
                "listen": {{"address": "127.0.0.1", "port": 1080}},
                "settings": {{"versions": ["5"], "udpRelay": false}}
            }}],
            "outbound": [{{
                "tag": "proxy",
                "protocol": "vless",
                "server": {{"address": "example.com", "port": 443}},
                "settings": {{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}},
                "transport": {{"type": "xhttp", "settings": {settings}}},
                "security": {{"type": "none"}}
            }}],
            "route": {{"final": "proxy"}}
        }}"#
    );
    let plan = parse_native_config_json(&json).unwrap();
    plan.outbounds()[0].stream().unwrap().xhttp().unwrap().clone()
}

fn template(source: &str) -> Arc<PacketRequestTemplate> {
    let endpoint = PacketHttpEndpoint::new(PacketHttpScheme::Https, "example.com").unwrap();
    let headers = ResolvedPacketFetchHeaders::new(vec![
        PacketHeader::new("User-Agent", b"R6V-test".to_vec()).unwrap(),
    ])
    .unwrap();
    Arc::new(
        PacketRequestTemplate::from_xhttp(
            &native_xhttp(source),
            PacketUpSelection::Explicit,
            endpoint,
            headers,
        )
        .unwrap(),
    )
}

fn default_session() -> PacketUpSession {
    PacketUpSession::new(
        template(r#"{"mode":"packet-up","padding":{"bytes":1}}"#),
        &mut FakeRandom::default(),
    )
    .unwrap()
}

struct OkDriver;

impl PacketHttpAttemptDriver for OkDriver {
    fn execute(
        &mut self,
        _attempt: &weneed_transport_core::PacketAttempt,
    ) -> PacketHttpAttemptOutcome {
        PacketHttpAttemptOutcome::Response { status: 200 }
    }
}

struct NoWait;

impl PacketRetryWait for NoWait {
    fn wait(&mut self, _delay: Duration) -> Result<(), PacketRetryWaitError> {
        Ok(())
    }
}

#[test]
fn generates_uuid_and_custom_table_session_ids() {
    let uuid = default_session();
    assert_eq!(uuid.session_id(), "00000000-0000-4000-8000-000000000000");

    let mut random = FakeRandom::with_samples([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    let custom = PacketUpSession::new(
        template(
            r#"{
                "mode":"packet-up",
                "padding":{"bytes":1},
                "placement":{
                    "session":{"in":"path","table":"Base62","length":11}
                }
            }"#,
        ),
        &mut random,
    )
    .unwrap();
    assert_eq!(custom.session_id(), "123456789AB");
}

#[test]
fn concurrent_reservations_are_unique_and_leave_no_accounting_debt() {
    let session = default_session();
    let mut workers = Vec::new();
    for _ in 0..32 {
        let session = session.clone();
        workers.push(thread::spawn(move || {
            let operation = session.reserve(vec![7]).unwrap();
            let sequence = operation.sequence();
            operation.drive_with(&mut OkDriver, &mut NoWait).unwrap();
            sequence
        }));
    }
    let mut sequences: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    sequences.sort_unstable();
    assert_eq!(sequences, (0..32).collect::<Vec<_>>());
    assert_eq!(
        session.status(),
        PacketUpSessionStatus {
            phase: PacketUpSessionPhase::Open,
            failure: None,
            next_sequence: 32,
            in_flight: 0,
        }
    );
}

#[test]
fn abandoned_sequence_fails_and_cancels_the_logical_session() {
    let session = default_session();
    let operation = session.reserve(b"lost".to_vec()).unwrap();
    assert_eq!(session.status().in_flight(), 1);
    drop(operation);
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Failed);
    assert_eq!(
        session.status().failure(),
        Some(PacketUpSessionFailure::OperationAbandoned(0))
    );
    assert!(session.cancellation().is_cancelled());
    assert_eq!(
        session.reserve(b"later".to_vec()).unwrap_err(),
        PacketUpSessionError::Failed(PacketUpSessionFailure::OperationAbandoned(0))
    );
}

#[test]
fn drive_guard_cancelled_future_abandons_only_its_reserved_session() {
    let session = default_session();
    let sibling = default_session();
    let operation = session.reserve(b"suspended".to_vec()).unwrap();
    let (guard, packet) = operation.begin_drive().unwrap();
    let mut future = Box::pin(async move {
        std::future::pending::<()>().await;
        drop((guard, packet));
    });
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(std::future::Future::poll(future.as_mut(), &mut context).is_pending());
    assert_eq!(session.status().in_flight(), 1);
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Open);

    drop(future);

    assert_eq!(session.status().in_flight(), 0);
    assert_eq!(
        session.status().failure(),
        Some(PacketUpSessionFailure::OperationAbandoned(0))
    );
    assert!(session.cancellation().is_cancelled());
    assert!(session.reserve(b"no replay".to_vec()).is_err());
    assert!(!sibling.cancellation().is_cancelled());
    sibling
        .reserve(b"still live".to_vec())
        .unwrap()
        .drive_with(&mut OkDriver, &mut NoWait)
        .unwrap();
    assert_eq!(sibling.status().in_flight(), 0);
    assert_eq!(sibling.status().phase(), PacketUpSessionPhase::Open);
}

#[test]
fn drive_guard_finish_preserves_the_exact_failure_and_releases_once() {
    for expected in [
        PacketDriveError::Wait(PacketRetryWaitError::Cancelled),
        PacketDriveError::Send(PacketSendError::Terminal(
            weneed_transport_core::PacketTerminalFailure::Cancelled,
        )),
    ] {
        let session = default_session();
        let (guard, packet) = session
            .reserve(b"cancelled".to_vec())
            .unwrap()
            .begin_drive()
            .unwrap();
        drop(packet);

        assert_eq!(guard.finish_drive(Err(expected)), Err(expected));
        assert_eq!(session.status().in_flight(), 0);
        assert_eq!(
            session.status().failure(),
            Some(PacketUpSessionFailure::Delivery(expected))
        );
        assert!(session.cancellation().is_cancelled());
    }
}

#[test]
fn drive_guard_rejects_another_sequence_completion() {
    let session = default_session();
    let (guard, packet) = session
        .reserve(b"reserved".to_vec())
        .unwrap()
        .begin_drive()
        .unwrap();
    drop(packet);
    let other = PacketReady::new(1, b"other".to_vec()).unwrap();
    let delivery = drive_packet_up(other, &mut OkDriver, &mut NoWait).unwrap();

    assert_eq!(
        guard.finish_drive(Ok(delivery)),
        Err(PacketDriveError::Send(PacketSendError::Terminal(
            weneed_transport_core::PacketTerminalFailure::LocalConstruction
        )))
    );
    assert_eq!(session.status().in_flight(), 0);
    assert_eq!(
        session.status().failure(),
        Some(PacketUpSessionFailure::AccountingInvariant)
    );
    assert!(session.cancellation().is_cancelled());
}

#[test]
fn drive_guard_begin_after_close_does_not_abandon_or_start_a_packet() {
    let session = default_session();
    let operation = session.reserve(b"reserved".to_vec()).unwrap();
    session.close();

    assert_eq!(
        operation.begin_drive().unwrap_err(),
        PacketDriveError::Send(PacketSendError::Terminal(
            weneed_transport_core::PacketTerminalFailure::Cancelled
        ))
    );
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Closed);
    assert_eq!(session.status().failure(), None);
    assert_eq!(session.status().in_flight(), 0);
}

#[test]
fn ambiguous_failure_fails_the_whole_session_without_retry() {
    struct AmbiguousDriver {
        attempts: usize,
    }
    impl PacketHttpAttemptDriver for AmbiguousDriver {
        fn execute(
            &mut self,
            _attempt: &weneed_transport_core::PacketAttempt,
        ) -> PacketHttpAttemptOutcome {
            self.attempts += 1;
            PacketHttpAttemptOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost)
        }
    }

    let session = default_session();
    let mut driver = AmbiguousDriver { attempts: 0 };
    let error = session
        .reserve(b"uncertain".to_vec())
        .unwrap()
        .drive_with(&mut driver, &mut NoWait)
        .unwrap_err();
    assert_eq!(driver.attempts, 1);
    assert_eq!(
        error,
        PacketDriveError::Send(PacketSendError::Ambiguous(
            AmbiguousPacketFailure::ConnectionLost
        ))
    );
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Failed);
}

#[test]
fn preflight_failure_retries_same_packet_on_a_fresh_parent() {
    struct RetryDriver {
        attempts: Vec<(u64, u8, PacketParent, Vec<u8>)>,
    }

    impl PacketHttpAttemptDriver for RetryDriver {
        fn execute(
            &mut self,
            attempt: &weneed_transport_core::PacketAttempt,
        ) -> PacketHttpAttemptOutcome {
            self.attempts.push((
                attempt.sequence(),
                attempt.attempt(),
                attempt.parent(),
                attempt.payload().to_vec(),
            ));
            if self.attempts.len() == 1 {
                PacketHttpAttemptOutcome::PreflightUnavailable
            } else {
                PacketHttpAttemptOutcome::Response { status: 200 }
            }
        }
    }

    let session = default_session();
    let mut driver = RetryDriver {
        attempts: Vec::new(),
    };
    session
        .reserve(b"retry-me".to_vec())
        .unwrap()
        .drive_with(&mut driver, &mut NoWait)
        .unwrap();

    assert_eq!(
        driver.attempts,
        vec![
            (0, 1, PacketParent::Existing, b"retry-me".to_vec()),
            (0, 2, PacketParent::Fresh, b"retry-me".to_vec()),
        ]
    );
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Open);
}

#[test]
fn reserved_operation_does_not_start_after_another_packet_fails() {
    struct CountingDriver {
        attempts: usize,
    }

    impl PacketHttpAttemptDriver for CountingDriver {
        fn execute(
            &mut self,
            _attempt: &weneed_transport_core::PacketAttempt,
        ) -> PacketHttpAttemptOutcome {
            self.attempts += 1;
            PacketHttpAttemptOutcome::Response { status: 200 }
        }
    }

    struct AmbiguousDriver;

    impl PacketHttpAttemptDriver for AmbiguousDriver {
        fn execute(
            &mut self,
            _attempt: &weneed_transport_core::PacketAttempt,
        ) -> PacketHttpAttemptOutcome {
            PacketHttpAttemptOutcome::Ambiguous(AmbiguousPacketFailure::ConnectionLost)
        }
    }

    let session = default_session();
    let pending = session.reserve(b"reserved-first".to_vec()).unwrap();
    let failing = session.reserve(b"fails-first".to_vec()).unwrap();
    failing
        .drive_with(&mut AmbiguousDriver, &mut NoWait)
        .unwrap_err();

    let mut driver = CountingDriver { attempts: 0 };
    assert_eq!(
        pending.drive_with(&mut driver, &mut NoWait).unwrap_err(),
        PacketDriveError::Send(PacketSendError::Terminal(
            weneed_transport_core::PacketTerminalFailure::Cancelled
        ))
    );
    assert_eq!(driver.attempts, 0);
    assert_eq!(session.status().in_flight(), 0);
}

#[test]
fn later_abandonment_does_not_overwrite_the_first_failure() {
    let session = default_session();
    let first = session.reserve(b"first".to_vec()).unwrap();
    let second = session.reserve(b"second".to_vec()).unwrap();
    drop(first);
    drop(second);

    assert_eq!(
        session.status(),
        PacketUpSessionStatus {
            phase: PacketUpSessionPhase::Failed,
            failure: Some(PacketUpSessionFailure::OperationAbandoned(0)),
            next_sequence: 2,
            in_flight: 0,
        }
    );
}

#[test]
fn sequence_exhaustion_fails_and_cancels_the_session() {
    let session = default_session();
    session.inner.state.lock().unwrap().next_sequence = u64::MAX;

    assert_eq!(
        session.reserve(Vec::new()).unwrap_err(),
        PacketUpSessionError::SequenceExhausted
    );
    assert_eq!(
        session.status().failure(),
        Some(PacketUpSessionFailure::SequenceExhausted)
    );
    assert!(session.cancellation().is_cancelled());
}

#[derive(Default)]
struct CapturingPool {
    requests: Arc<Mutex<Vec<(PacketParent, u64, String)>>>,
}

impl PacketParentPool for CapturingPool {
    type Lease = CapturingLease;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        Ok(CapturingLease {
            requirement,
            requests: Arc::clone(&self.requests),
        })
    }
}

struct CapturingLease {
    requirement: PacketParent,
    requests: Arc<Mutex<Vec<(PacketParent, u64, String)>>>,
}

impl PacketParentLease for CapturingLease {
    type Exchange = CapturingExchange;

    fn stage(
        self,
        request: PacketHttpRequest,
    ) -> Result<Self::Exchange, PacketPreflightFailure> {
        let sequence = request.plan().sequence();
        let uri = request.parts().absolute_uri().to_owned();
        self.requests
            .lock()
            .unwrap()
            .push((self.requirement, sequence, uri));
        Ok(CapturingExchange)
    }
}

struct CapturingExchange;

impl PacketUncommittedExchange for CapturingExchange {
    fn commit(self) -> PacketCommittedOutcome {
        PacketCommittedOutcome::Response { status: 200 }
    }
}

#[test]
fn planned_operations_reuse_the_session_id_and_caller_owned_pool() {
    let session = default_session();
    let mut pool = CapturingPool::default();
    for payload in [b"one".to_vec(), b"two".to_vec()] {
        session
            .reserve(payload)
            .unwrap()
            .drive_planned(&mut FakeRandom::default(), &mut pool)
            .unwrap();
    }
    let requests = pool.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].0, PacketParent::Existing);
    assert_eq!(requests[1].0, PacketParent::Existing);
    assert_eq!((requests[0].1, requests[1].1), (0, 1));
    for (_, _, uri) in requests.iter() {
        assert!(uri.contains(session.session_id()));
    }
}

#[test]
fn close_rejects_new_packets_without_reclassifying_success() {
    let session = default_session();
    session.close();
    assert_eq!(session.status().phase(), PacketUpSessionPhase::Closed);
    assert_eq!(
        session.reserve(Vec::new()).unwrap_err(),
        PacketUpSessionError::Closed
    );
}
