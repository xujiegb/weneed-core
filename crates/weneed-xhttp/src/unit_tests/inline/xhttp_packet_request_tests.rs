// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::sync::Arc;

use weneed_config_adapter::{XhttpPlan, parse_native_config_json};
use weneed_transport_core::{PacketAttemptOutcome, PacketReady};

use super::*;
use crate::{PacketRetryWait, PacketRetryWaitError, drive_packet_up};

#[derive(Default)]
struct FakeRandom {
    samples: VecDeque<i32>,
    tokenish: VecDeque<String>,
    sample_calls: usize,
}

impl FakeRandom {
    fn with_samples(samples: impl IntoIterator<Item = i32>) -> Self {
        Self {
            samples: samples.into_iter().collect(),
            ..Self::default()
        }
    }
}

impl PacketRequestRandom for FakeRandom {
    fn sample_inclusive(
        &mut self,
        from: i32,
        _to: i32,
    ) -> Result<i32, PacketRequestRandomError> {
        self.sample_calls += 1;
        Ok(self.samples.pop_front().unwrap_or(from))
    }

    fn tokenish_padding(
        &mut self,
        _target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        self.tokenish
            .pop_front()
            .ok_or(PacketRequestRandomError::Unavailable)
    }
}

struct UpperBoundRandom;

impl PacketRequestRandom for UpperBoundRandom {
    fn sample_inclusive(
        &mut self,
        _from: i32,
        to: i32,
    ) -> Result<i32, PacketRequestRandomError> {
        Ok(to)
    }

    fn tokenish_padding(
        &mut self,
        _target_huffman_bytes: usize,
    ) -> Result<String, PacketRequestRandomError> {
        Err(PacketRequestRandomError::Unavailable)
    }
}

#[test]
fn system_packet_random_samples_inclusively_and_reuses_tokenish_generator() {
    let mut random = SystemPacketRequestRandom::new();
    assert_eq!(random.sample_inclusive(7, 7).unwrap(), 7);
    assert!(random.sample_inclusive(8, 7).is_err());
    for _ in 0..1_024 {
        assert!((-3..=5).contains(&random.sample_inclusive(-3, 5).unwrap()));
    }
    let tokenish = random.tokenish_padding(64).unwrap();
    assert_ne!(tokenish, "");
    assert!(tokenish.bytes().all(|byte| byte.is_ascii_alphanumeric()));
}

fn endpoint() -> PacketHttpEndpoint {
    PacketHttpEndpoint::new(PacketHttpScheme::Https, "example.com").unwrap()
}

#[test]
fn ranges_are_right_open_unless_fixed() {
    let mut fixed_random = FakeRandom::default();
    assert_eq!(
        sample_range(EffectiveRange::new(10, 13), &mut UpperBoundRandom).unwrap(),
        12
    );
    assert_eq!(
        sample_range(EffectiveRange::new(13, 13), &mut fixed_random).unwrap(),
        13
    );
    assert_eq!(fixed_random.sample_calls, 0);
    assert_eq!(
        sample_range(
            EffectiveRange::new(10, 13),
            &mut FakeRandom::with_samples([13])
        )
        .unwrap_err(),
        PacketRequestBuildError::RandomSampleOutOfRange
    );
}

fn headers() -> ResolvedPacketFetchHeaders {
    ResolvedPacketFetchHeaders::new(vec![
        PacketHeader::new("User-Agent", b"resolved-browser".to_vec()).unwrap(),
        PacketHeader::new("Accept", b"*/*".to_vec()).unwrap(),
    ])
    .unwrap()
}

fn native_xhttp_outbound(settings: &str) -> XhttpPlan {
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

fn native_xhttp_inbound(settings: &str) -> XhttpPlan {
    let json = format!(
        r#"{{
            "general": {{"schema": {{"major": 1, "minor": 0}}}},
            "inbound": [{{
                "tag": "server",
                "protocol": "vless",
                "listen": {{"address": "127.0.0.1", "port": 443}},
                "settings": {{"users": [{{"uuid": "00112233-4455-6677-8899-aabbccddeeff"}}]}},
                "transport": {{"type": "xhttp", "settings": {settings}}},
                "security": {{"type": "none"}}
            }}],
            "outbound": [{{"tag": "direct", "protocol": "direct"}}],
            "route": {{"final": "direct"}}
        }}"#
    );
    let plan = parse_native_config_json(&json).unwrap();
    plan.inbounds()[0].stream().unwrap().xhttp().unwrap().clone()
}

fn template(source: &str) -> PacketRequestTemplate {
    PacketRequestTemplate::from_xhttp(
        &native_xhttp_outbound(source),
        PacketUpSelection::Explicit,
        endpoint(),
        headers(),
    )
    .unwrap()
}

fn attempt(sequence: u64, payload: &[u8]) -> PacketAttempt {
    let (_, attempt) = PacketReady::new(sequence, payload.to_vec())
        .unwrap()
        .begin();
    attempt
}

#[test]
fn body_plan_freezes_mutation_order_and_defaults() {
    let template = template(
        r#"{
            "mode":"packet-up",
            "path":"/api?fixed=1",
            "placement":{
                "session":{"in":"header"},
                "seq":{"in":"query"}
            },
            "padding":{"bytes":3}
        }"#,
    );
    let attempt = attempt(7, b"payload");
    let plan = template
        .freeze("session", &attempt, &mut FakeRandom::with_samples([3]))
        .unwrap();

    assert_eq!(plan.base_path(), "/api/");
    assert_eq!(plan.base_query(), "fixed=1");
    assert_eq!(plan.headers(), headers().fields());
    assert_eq!(
        plan.mutations(),
        [
            PacketRequestMutation::Payload(PacketPayloadMutation::Body),
            PacketRequestMutation::Padding(PacketPaddingMutation {
                placement: PaddingPlacement::QueryInHeader,
                key: "x_padding".to_owned(),
                header: "Referer".to_owned(),
                value: "XXX".to_owned(),
            }),
            PacketRequestMutation::Session(PacketMetadataMutation {
                placement: MetadataPlacement::Header,
                key: "X-Session".to_owned(),
                value: "session".to_owned(),
            }),
            PacketRequestMutation::Sequence(PacketMetadataMutation {
                placement: MetadataPlacement::Query,
                key: "x_seq".to_owned(),
                value: "7".to_owned(),
            }),
        ]
    );
}

#[test]
fn header_payload_chunks_are_sampled_before_padding_once() {
    let template = template(
        r#"{
            "mode":"packet-up",
            "placement":{
                "uplinkData":{"in":"header","key":"X-Data","chunkBytes":{"min":64,"max":66}}
            },
            "padding":{
                "obfsMode":true,
                "placement":"cookie",
                "key":"pad",
                "bytes":{"min":3,"max":5}
            }
        }"#,
    );
    let attempt = attempt(2, b"1234567");
    let mut random = FakeRandom::with_samples([64, 3]);
    let plan = template.freeze("session", &attempt, &mut random).unwrap();

    assert_eq!(random.sample_calls, 2);
    assert_eq!(
        plan.mutations()[0],
        PacketRequestMutation::Payload(PacketPayloadMutation::HeaderChunks {
            key_prefix: "X-Data-".to_owned(),
            encoded_chunk_sizes: vec![10],
        })
    );
    assert_eq!(
        plan.mutations()[1],
        PacketRequestMutation::Padding(PacketPaddingMutation {
            placement: PaddingPlacement::Cookie,
            key: "pad".to_owned(),
            header: "X-Padding".to_owned(),
            value: "XXX".to_owned(),
        })
    );
}

#[test]
fn empty_header_payload_needs_no_chunk_sample() {
    let template = template(
        r#"{
            "mode":"packet-up",
            "placement":{"uplinkData":{"in":"header"}},
            "padding":{"bytes":{"min":1,"max":2}}
        }"#,
    );
    let attempt = attempt(0, b"");
    let mut random = FakeRandom::with_samples([1]);
    let plan = template.freeze("session", &attempt, &mut random).unwrap();

    assert_eq!(random.sample_calls, 1);
    assert_eq!(
        plan.mutations()[0],
        PacketRequestMutation::Payload(PacketPayloadMutation::HeaderChunks {
            key_prefix: "X-Data-".to_owned(),
            encoded_chunk_sizes: Vec::new(),
        })
    );
}

#[test]
fn custom_path_session_cannot_smuggle_an_extra_segment() {
    let template = template(r#"{"mode":"packet-up","padding":{"bytes":1}}"#);
    let attempt = attempt(0, b"payload");
    let error = template
        .freeze("bad/session", &attempt, &mut FakeRandom::with_samples([1]))
        .unwrap_err();

    assert_eq!(error, PacketRequestBuildError::InvalidMetadataValue);
}

#[test]
fn metadata_validation_matches_go_header_and_cookie_wire_rules() {
    let header_template = template(
        r#"{
            "mode":"packet-up",
            "placement":{"session":{"in":"header"}},
            "padding":{"bytes":1}
        }"#,
    );
    let header_attempt = attempt(0, b"payload");
    header_template
        .freeze(
            "session with\tspace",
            &header_attempt,
            &mut FakeRandom::with_samples([1]),
        )
        .unwrap();

    let cookie_template = template(
        r#"{
            "mode":"packet-up",
            "placement":{"session":{"in":"cookie"}},
            "padding":{"bytes":1}
        }"#,
    );
    let cookie_attempt = attempt(0, b"payload");
    cookie_template
        .freeze(
            "session, with space",
            &cookie_attempt,
            &mut FakeRandom::with_samples([1]),
        )
        .unwrap();

    for invalid in ["session\"quote", "session\\slash", "session;tail"] {
        assert_eq!(
            cookie_template
                .freeze(invalid, &cookie_attempt, &mut FakeRandom::with_samples([1]),)
                .unwrap_err(),
            PacketRequestBuildError::InvalidMetadataValue
        );
    }
}

#[test]
fn resolved_header_validation_fails_before_parent_acquisition() {
    PacketHeader::new("X-Test", b"visible\t value\x80".to_vec()).unwrap();
    for value in [
        b"bad\0".as_slice(),
        b"bad\r\n".as_slice(),
        b"bad\x7f".as_slice(),
    ] {
        assert_eq!(
            PacketHeader::new("X-Test", value.to_vec()).unwrap_err(),
            PacketRequestBuildError::InvalidHeaderValue
        );
    }
}

#[test]
fn tokenish_padding_is_injected_once_and_checked_for_wire_safety() {
    let template = template(
        r#"{
            "mode":"packet-up",
            "padding":{
                "obfsMode":true,
                "method":"tokenish",
                "bytes":4
            }
        }"#,
    );
    let attempt = attempt(0, b"payload");
    let mut random = FakeRandom::with_samples([4]);
    random.tokenish.push_back("Ab9Z".to_owned());
    let plan = template.freeze("session", &attempt, &mut random).unwrap();

    let PacketRequestMutation::Padding(padding) = &plan.mutations()[1] else {
        panic!("second mutation must be padding");
    };
    assert_eq!(padding.value(), "Ab9Z");
    assert!(random.tokenish.is_empty());

    let mut invalid_random = FakeRandom::with_samples([4]);
    invalid_random.tokenish.push_back("Ab;Z".to_owned());
    assert_eq!(
        template
            .freeze("session", &attempt, &mut invalid_random)
            .unwrap_err(),
        PacketRequestBuildError::InvalidTokenishPadding
    );
}

#[test]
fn packet_plans_share_session_stable_request_data() {
    let template = template(r#"{"mode":"packet-up","padding":{"bytes":1}}"#);
    let first_attempt = attempt(0, b"one");
    let second_attempt = attempt(1, b"two");
    let first = template
        .freeze(
            "session",
            &first_attempt,
            &mut FakeRandom::with_samples([1]),
        )
        .unwrap();
    let second = template
        .freeze(
            "session",
            &second_attempt,
            &mut FakeRandom::with_samples([1]),
        )
        .unwrap();

    assert!(Arc::ptr_eq(&first.request, &second.request));
}

#[derive(Clone, Debug)]
struct RequestSnapshot {
    requirement: PacketParent,
}

enum AcquireStep {
    Lease(PacketCommittedOutcome),
    Fail(PacketPreflightFailure),
}

struct FakeExchange {
    outcome: PacketCommittedOutcome,
}
#[derive(Clone)]
struct SharedFakePool {
    state: Arc<std::sync::Mutex<SharedFakeState>>,
}

struct SharedFakeState {
    steps: VecDeque<AcquireStep>,
    requirements: Vec<PacketParent>,
    requests: Vec<RequestSnapshot>,
}

struct SharedFakeLease {
    state: Arc<std::sync::Mutex<SharedFakeState>>,
    outcome: PacketCommittedOutcome,
}

impl PacketParentPool for SharedFakePool {
    type Lease = SharedFakeLease;

    fn acquire(
        &mut self,
        requirement: PacketParent,
    ) -> Result<Self::Lease, PacketPreflightFailure> {
        let mut state = self.state.lock().unwrap();
        state.requirements.push(requirement);
        match state.steps.pop_front().expect("fake acquire step") {
            AcquireStep::Fail(error) => Err(error),
            AcquireStep::Lease(outcome) => Ok(SharedFakeLease {
                state: Arc::clone(&self.state),
                outcome,
            }),
        }
    }
}

impl PacketParentLease for SharedFakeLease {
    type Exchange = FakeExchange;

    fn stage(
        self,
        request: PacketHttpRequest,
    ) -> Result<Self::Exchange, PacketPreflightFailure> {
        self.state.lock().unwrap().requests.push(RequestSnapshot {
            requirement: request.parent(),
        });
        Ok(FakeExchange {
            outcome: self.outcome,
        })
    }
}

impl PacketUncommittedExchange for FakeExchange {
    fn commit(self) -> PacketCommittedOutcome {
        self.outcome
    }
}

fn shared_pool(steps: impl IntoIterator<Item = AcquireStep>) -> SharedFakePool {
    SharedFakePool {
        state: Arc::new(std::sync::Mutex::new(SharedFakeState {
            steps: steps.into_iter().collect(),
            requirements: Vec::new(),
            requests: Vec::new(),
        })),
    }
}

#[derive(Default)]
struct NoCancelWait {
    waits: Vec<Duration>,
}

impl PacketRetryWait for NoCancelWait {
    fn wait(&mut self, delay: Duration) -> Result<(), PacketRetryWaitError> {
        self.waits.push(delay);
        Ok(())
    }
}

#[test]
fn pure_request_planner_preserves_frozen_retry_ownership_without_a_pool() {
    let mut planner = PacketRequestPlanner::new(
        template(r#"{"mode":"packet-up","padding":{"bytes":{"min":2,"max":4}}}"#),
        "session",
        FakeRandom::with_samples([2]),
    );
    let (in_flight, first) = PacketReady::new(3, b"payload".to_vec()).unwrap().begin();
    let first_request = planner.bind_request(&first).unwrap();
    let sample_calls = planner.random.sample_calls;
    assert!(sample_calls > 0);
    let weneed_transport_core::PacketProgress::Retry { packet, .. } =
        in_flight.complete(PacketAttemptOutcome::PreflightUnavailable)
    else {
        panic!("preflight unavailable must permit the same operation's retry");
    };
    let (_, retry) = packet.begin();
    let retry_request = planner.bind_request(&retry).unwrap();

    assert_eq!(first_request.parent(), PacketParent::Existing);
    assert_eq!(retry_request.parent(), PacketParent::Fresh);
    assert!(Arc::ptr_eq(first_request.plan(), retry_request.plan()));
    assert!(Arc::ptr_eq(first_request.parts(), retry_request.parts()));
    assert!(Arc::ptr_eq(
        &first_request.payload(),
        &retry_request.payload()
    ));
    assert_eq!(planner.random.sample_calls, sample_calls);
    assert_eq!(planner.last_build_error(), None);
}

#[test]
fn pure_request_planner_rejects_equal_bytes_from_another_operation() {
    let mut planner = PacketRequestPlanner::new(
        template(r#"{"mode":"packet-up","padding":{"bytes":1}}"#),
        "session",
        FakeRandom::default(),
    );
    let first = attempt(3, b"same");
    let first_request = planner.bind_request(&first).unwrap();
    let copied = attempt(3, b"same");

    assert!(matches!(
        planner.bind_request(&copied),
        Err(PacketRequestBuildError::AttemptMismatch)
    ));
    assert_eq!(
        planner.last_build_error(),
        Some(PacketRequestBuildError::AttemptMismatch)
    );
    assert!(Arc::ptr_eq(
        planner.request_plan().unwrap(),
        first_request.plan()
    ));
}

#[test]
fn preflight_retry_reuses_one_plan_and_requires_a_fresh_parent() {
    let pool = shared_pool([
        AcquireStep::Fail(PacketPreflightFailure::Unavailable),
        AcquireStep::Lease(PacketCommittedOutcome::Response { status: 200 }),
    ]);
    let state = Arc::clone(&pool.state);
    let mut driver = PlannedPacketHttpDriver::new(
        template(r#"{"mode":"packet-up","padding":{"bytes":2}}"#),
        "session",
        FakeRandom::with_samples([2]),
        pool,
    );
    let mut waiter = NoCancelWait::default();

    let delivery = drive_packet_up(
        PacketReady::new(1, b"payload".to_vec()).unwrap(),
        &mut driver,
        &mut waiter,
    )
    .unwrap();

    assert_eq!(delivery.sequence(), 1);
    let state = state.lock().unwrap();
    assert_eq!(
        state.requirements,
        [PacketParent::Existing, PacketParent::Fresh]
    );
    assert_eq!(state.requests.len(), 1);
    assert_eq!(state.requests[0].requirement, PacketParent::Fresh);
    assert_eq!(waiter.waits, [Duration::from_millis(200)]);
}

#[test]
fn acquire_failure_is_preflight_but_commit_failure_is_terminal_ambiguous() {
    let pool = shared_pool([
        AcquireStep::Fail(PacketPreflightFailure::Unavailable),
        AcquireStep::Lease(PacketCommittedOutcome::Ambiguous(
            AmbiguousPacketFailure::Transport,
        )),
    ]);
    let state = Arc::clone(&pool.state);
    let mut driver = PlannedPacketHttpDriver::new(
        template(r#"{"mode":"packet-up","padding":{"bytes":1}}"#),
        "session",
        FakeRandom::with_samples([1]),
        pool,
    );

    let error = drive_packet_up(
        PacketReady::new(2, b"payload".to_vec()).unwrap(),
        &mut driver,
        &mut NoCancelWait::default(),
    )
    .unwrap_err();

    assert_eq!(
        error,
        crate::PacketDriveError::Send(weneed_transport_core::PacketSendError::Ambiguous(
            AmbiguousPacketFailure::Transport
        ))
    );
    let state = state.lock().unwrap();
    assert_eq!(
        state.requirements,
        [PacketParent::Existing, PacketParent::Fresh]
    );
    assert_eq!(state.requests.len(), 1);
}

#[test]
fn mismatched_retry_is_rejected_before_parent_acquisition() {
    let pool = shared_pool([AcquireStep::Lease(PacketCommittedOutcome::Response {
        status: 200,
    })]);
    let state = Arc::clone(&pool.state);
    let mut driver = PlannedPacketHttpDriver::new(
        template(r#"{"mode":"packet-up","padding":{"bytes":1}}"#),
        "session",
        FakeRandom::with_samples([1]),
        pool,
    );
    let first = attempt(1, b"one");
    assert!(matches!(
        driver.execute(&first),
        PacketHttpAttemptOutcome::Response { .. }
    ));

    let mismatched = attempt(1, b"two");
    assert_eq!(
        driver.execute(&mismatched),
        PacketHttpAttemptOutcome::Terminal(PacketTerminalFailure::LocalConstruction)
    );
    assert_eq!(
        driver.last_build_error(),
        Some(PacketRequestBuildError::AttemptMismatch)
    );
    let state = state.lock().unwrap();
    assert_eq!(state.requirements.len(), 1);
}

#[test]
fn equal_bytes_from_a_different_arc_are_not_the_same_retry() {
    let pool = shared_pool([AcquireStep::Lease(PacketCommittedOutcome::Response {
        status: 200,
    })]);
    let state = Arc::clone(&pool.state);
    let mut driver = PlannedPacketHttpDriver::new(
        template(r#"{"mode":"packet-up","padding":{"bytes":1}}"#),
        "session",
        FakeRandom::with_samples([1]),
        pool,
    );
    let first = attempt(1, b"same");
    assert!(matches!(
        driver.execute(&first),
        PacketHttpAttemptOutcome::Response { .. }
    ));

    let copied = attempt(1, b"same");
    assert_eq!(
        driver.execute(&copied),
        PacketHttpAttemptOutcome::Terminal(PacketTerminalFailure::LocalConstruction)
    );
    assert_eq!(
        driver.last_build_error(),
        Some(PacketRequestBuildError::AttemptMismatch)
    );
    assert_eq!(state.lock().unwrap().requirements.len(), 1);
}

#[test]
fn explicit_and_resolved_auto_modes_cannot_be_confused() {
    let explicit = native_xhttp_outbound(r#"{"mode":"packet-up"}"#);
    let automatic = native_xhttp_inbound(r#"{"mode":"auto"}"#);

    assert!(
        PacketRequestTemplate::from_xhttp(
            &explicit,
            PacketUpSelection::ResolvedAuto,
            endpoint(),
            headers(),
        )
        .is_err()
    );
    assert!(
        PacketRequestTemplate::from_xhttp(
            &automatic,
            PacketUpSelection::Explicit,
            endpoint(),
            headers(),
        )
        .is_err()
    );
    PacketRequestTemplate::from_xhttp(
        &automatic,
        PacketUpSelection::ResolvedAuto,
        endpoint(),
        headers(),
    )
    .unwrap();
}

#[test]
fn host_header_cannot_escape_endpoint_ownership() {
    let error = ResolvedPacketFetchHeaders::new(vec![
        PacketHeader::new("Host", b"other.example".to_vec()).unwrap(),
    ])
    .unwrap_err();
    assert_eq!(error, PacketRequestBuildError::HostHeaderNotAllowed);
}

#[test]
fn configured_header_chunk_size_below_64_is_rejected_and_minimum_64_chunks() {
    let rejected_json = r#"{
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
            "server": {"address": "example.com", "port": 443},
            "settings": {"uuid": "00112233-4455-6677-8899-aabbccddeeff"},
            "transport": {
                "type": "xhttp",
                "settings": {
                    "mode": "packet-up",
                    "placement": {"uplinkData": {"in": "header", "chunkBytes": 4}},
                    "padding": {"bytes": 1}
                }
            },
            "security": {"type": "none"}
        }],
        "route": {"final": "proxy"}
    }"#;
    assert!(parse_native_config_json(rejected_json).is_err());

    let template = template(
        r#"{
            "mode":"packet-up",
            "placement":{"uplinkData":{"in":"header","chunkBytes":64}},
            "padding":{"bytes":1}
        }"#,
    );
    let attempt = attempt(0, &[7; 60]);
    let plan = template
        .freeze(
            "session",
            &attempt,
            &mut FakeRandom::with_samples([64, 64, 1]),
        )
        .unwrap();

    assert_eq!(
        plan.mutations()[0],
        PacketRequestMutation::Payload(PacketPayloadMutation::HeaderChunks {
            key_prefix: "X-Data-".to_owned(),
            encoded_chunk_sizes: vec![64, 16],
        })
    );
}

#[test]
fn native_session_id_length_uses_exact_nk_weights_and_closed_bounds() {
    struct StepRng(u64);
    impl PacketRequestRandom for StepRng {
        fn sample_inclusive(
            &mut self,
            from: i32,
            to: i32,
        ) -> Result<i32, PacketRequestRandomError> {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let span = i64::from(to) - i64::from(from) + 1;
            let v = i64::try_from((self.0 >> 32) % u64::try_from(span).unwrap()).unwrap();
            Ok(i32::try_from(i64::from(from) + v).unwrap())
        }

        fn tokenish_padding(
            &mut self,
            target_huffman_bytes: usize,
        ) -> Result<String, PacketRequestRandomError> {
            Ok("a".repeat(target_huffman_bytes))
        }
    }

    let mut rng = StepRng(0x1234_5678_9abc_def0);
    let mut counts = [0usize; 5]; // lengths 1..=4
    for _ in 0..3000 {
        let len = sample_weighted_session_length(2, 1, 4, &mut rng).unwrap();
        assert!((1..=4).contains(&len));
        counts[len] += 1;
    }
    // Closed bounds 1 and 4 are both reachable, and weights 2^k increase strongly.
    assert!(counts[1] > 50, "min bound len=1 should be reachable: {counts:?}");
    assert!(counts[2] > counts[1], "2^2 > 2^1 expected: {counts:?}");
    assert!(counts[3] > counts[2], "2^3 > 2^2 expected: {counts:?}");
    assert!(counts[4] > counts[3], "2^4 > 2^3 expected: {counts:?}");

    let sid = generate_table_session_id("ab", EffectiveRange { from: 1, to: 4 }, true, &mut rng)
        .unwrap();
    assert!((1..=4).contains(&sid.len()));
    assert!(sid.bytes().all(|b| b == b'a' || b == b'b'));
}
