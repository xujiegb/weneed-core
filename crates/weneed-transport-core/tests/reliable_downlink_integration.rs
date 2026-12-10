// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::time::Duration;

use weneed_transport_core::downlink::{
    AttachCompletion, AttachOutcome, DownlinkAttachFencing, DownlinkBodyFailure,
    DownlinkBodyGeneration, DownlinkCapability, DownlinkClient, DownlinkFrame,
    DownlinkFrameDecoder, DownlinkFrameObservation, DownlinkFrameType, DownlinkInterrupt,
    DownlinkReadDisposition, DownlinkServer, DownlinkServerError, DownlinkSinkGeneration,
    RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD, RELIABLE_DOWNLINK_PREFACE, ReconnectPlan,
    RecoveryObservation, ReliableDownlinkAttachPlan,
};

fn encode_attach_body(plan: &ReliableDownlinkAttachPlan) -> Vec<u8> {
    let mut body = RELIABLE_DOWNLINK_PREFACE.to_vec();
    body.extend(
        DownlinkFrame::new(DownlinkFrameType::Hello, plan.hello_offset(), Vec::new())
            .unwrap()
            .encode()
            .unwrap(),
    );
    for replay in plan.replay() {
        body.extend(
            DownlinkFrame::new(
                DownlinkFrameType::Data,
                replay.offset(),
                replay.payload().to_vec(),
            )
            .unwrap()
            .encode()
            .unwrap(),
        );
    }
    body
}

fn encode_data(offset: u64, payload: &[u8]) -> Vec<u8> {
    DownlinkFrame::new(DownlinkFrameType::Data, offset, payload.to_vec())
        .unwrap()
        .encode()
        .unwrap()
}

fn decode_fragmented(
    decoder: &mut DownlinkFrameDecoder,
    encoded: &[u8],
    chunk_pattern: &[usize],
) -> Vec<DownlinkFrame> {
    let mut frames = Vec::new();
    let mut offset = 0usize;
    let mut chunk_index = 0usize;
    while offset < encoded.len() {
        let requested = chunk_pattern[chunk_index % chunk_pattern.len()].max(1);
        let end = offset.saturating_add(requested).min(encoded.len());
        let mut local = offset;
        while local < end {
            let progress = decoder.push(&encoded[local..end]).unwrap();
            assert!(progress.consumed() > 0);
            local += progress.consumed();
            if let Some(frame) = progress.into_frame() {
                frames.push(frame);
            }
        }
        offset = end;
        chunk_index += 1;
    }
    frames
}

struct DownlinkHarness {
    server: DownlinkServer,
    client: DownlinkClient,
    sink: DownlinkSinkGeneration,
    body: DownlinkBodyGeneration,
    decoder: DownlinkFrameDecoder,
}

fn establish_reliable_downlink() -> DownlinkHarness {
    let mut server = DownlinkServer::v9d();
    let initial_plan = server.begin_attach(0, Duration::ZERO).unwrap();
    assert_eq!(initial_plan.replay(), &[]);

    let mut client = DownlinkClient::new();
    let initial_body = client.start_initial(DownlinkCapability::ExactV1).unwrap();
    let mut initial_decoder = DownlinkFrameDecoder::new();
    let initial_frames = decode_fragmented(
        &mut initial_decoder,
        &encode_attach_body(&initial_plan),
        &[1, 2, 5, 13],
    );
    assert_eq!(initial_frames.len(), 1);
    assert_eq!(
        client
            .observe_frame(initial_body.generation(), initial_frames[0].clone())
            .unwrap(),
        DownlinkFrameObservation::Accepted
    );
    let initial_attach = server
        .complete_attach(
            initial_plan.operation(),
            AttachOutcome::Ready,
            Duration::ZERO,
        )
        .unwrap();
    let initial_sink = match initial_attach {
        AttachCompletion::Committed {
            sink,
            replaced: None,
        } => sink,
        unexpected => panic!("unexpected initial attach: {unexpected:?}"),
    };

    DownlinkHarness {
        server,
        client,
        sink: initial_sink,
        body: initial_body.generation(),
        decoder: initial_decoder,
    }
}

fn interrupt_after_delivering_first_frame(
    harness: &mut DownlinkHarness,
    payload: &[u8],
) -> ReconnectPlan {
    let write = harness.server.push_data(payload).unwrap();
    assert_eq!(write.sink(), Some(harness.sink));
    assert_eq!(write.frames().len(), 2);

    let first = &write.frames()[0];
    let first_encoded = encode_data(first.offset(), first.payload());
    let first_frames =
        decode_fragmented(&mut harness.decoder, &first_encoded, &[3, 17, 4093, 65_537]);
    assert_eq!(first_frames.len(), 1);
    assert_eq!(
        harness
            .client
            .observe_frame(harness.body, first_frames[0].clone())
            .unwrap(),
        DownlinkFrameObservation::Accepted
    );
    assert_eq!(harness.client.delivered_offset(), 0);
    assert_eq!(harness.server.acknowledged_offset(), 0);

    let mut prefix = [0u8; 31];
    let read = harness
        .client
        .read(&mut prefix, Duration::from_secs(1))
        .unwrap();
    assert_eq!(read.copied(), prefix.len());
    assert_eq!(prefix, payload[..prefix.len()]);
    assert_eq!(read.ack_offset(), Some(31));
    harness
        .server
        .acknowledge(read.ack_offset().unwrap())
        .unwrap();
    assert_eq!(
        harness.server.retained_bytes(),
        payload.len().checked_sub(prefix.len()).unwrap()
    );

    let mut first_remainder = vec![0u8; first.payload().len() - prefix.len()];
    let read = harness
        .client
        .read(&mut first_remainder, Duration::from_secs(1))
        .unwrap();
    assert_eq!(read.copied(), first_remainder.len());
    assert_eq!(
        first_remainder,
        payload[prefix.len()..first.payload().len()]
    );
    assert_eq!(read.disposition(), DownlinkReadDisposition::Pending);
    let delivered_first = u64::try_from(first.payload().len()).unwrap();
    assert_eq!(read.ack_offset(), Some(delivered_first));
    harness.server.acknowledge(delivered_first).unwrap();

    let now = Duration::from_secs(2);
    let recovery = harness.server.sink_lost(harness.sink, now).unwrap();
    assert!(matches!(recovery, RecoveryObservation::Started { .. }));
    let reconnect = match harness
        .client
        .body_failed(harness.body, DownlinkBodyFailure::Interrupted, now)
        .unwrap()
    {
        DownlinkInterrupt::Reconnect(plan) => plan,
        unexpected => panic!("unexpected client interrupt: {unexpected:?}"),
    };
    assert_eq!(reconnect.resume_offset(), delivered_first);
    reconnect
}

fn resume_remaining_replay(
    harness: &mut DownlinkHarness,
    reconnect: ReconnectPlan,
    payload: &[u8],
) {
    let now = Duration::from_secs(2);
    let reconnect_plan = harness
        .server
        .begin_attach(reconnect.resume_offset(), now)
        .unwrap();
    assert_eq!(reconnect_plan.replay().len(), 1);
    assert_eq!(
        reconnect_plan.replay()[0].payload(),
        &payload[RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD..]
    );
    let reconnect_body = harness
        .client
        .reconnect_response(
            reconnect.operation(),
            DownlinkCapability::ExactV1,
            now + Duration::from_millis(10),
        )
        .unwrap();
    let encoded_reconnect = encode_attach_body(&reconnect_plan);
    let attached = harness
        .server
        .complete_attach(
            reconnect_plan.operation(),
            AttachOutcome::Ready,
            now + Duration::from_millis(10),
        )
        .unwrap();
    let reconnect_sink = match attached {
        AttachCompletion::Committed {
            sink,
            replaced: None,
        } => sink,
        unexpected => panic!("unexpected reconnect attach: {unexpected:?}"),
    };

    let mut reconnect_decoder = DownlinkFrameDecoder::new();
    let reconnect_frames =
        decode_fragmented(&mut reconnect_decoder, &encoded_reconnect, &[1, 7, 19, 251]);
    assert_eq!(reconnect_frames.len(), 2);
    assert_eq!(
        harness
            .client
            .observe_frame(reconnect_body.generation(), reconnect_frames[0].clone())
            .unwrap(),
        DownlinkFrameObservation::Accepted
    );
    assert_eq!(
        harness
            .client
            .observe_frame(reconnect_body.generation(), reconnect_frames[1].clone())
            .unwrap(),
        DownlinkFrameObservation::Accepted
    );

    let mut suffix = vec![0u8; payload.len() - RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD];
    let read = harness
        .client
        .read(&mut suffix, now + Duration::from_millis(20))
        .unwrap();
    assert_eq!(suffix, payload[RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD..]);
    let complete_offset = u64::try_from(payload.len()).unwrap();
    assert_eq!(read.ack_offset(), Some(complete_offset));
    harness.server.acknowledge(complete_offset).unwrap();
    assert_eq!(harness.server.retained_bytes(), 0);

    let close = harness.server.close();
    assert_eq!(close.sink(), Some(reconnect_sink));
    assert_eq!(close.offset(), complete_offset);
    let close_frame = DownlinkFrame::new(DownlinkFrameType::Close, close.offset(), Vec::new())
        .unwrap()
        .encode()
        .unwrap();
    let close_frames = decode_fragmented(&mut reconnect_decoder, &close_frame, &[2, 3, 5]);
    assert_eq!(close_frames.len(), 1);
    assert_eq!(
        harness
            .client
            .observe_frame(reconnect_body.generation(), close_frames[0].clone())
            .unwrap(),
        DownlinkFrameObservation::CleanEof
    );
    let mut eof = [0u8; 1];
    assert_eq!(
        harness
            .client
            .read(&mut eof, now + Duration::from_millis(30))
            .unwrap()
            .disposition(),
        DownlinkReadDisposition::Eof
    );
}

#[test]
fn delivered_ack_resumes_exact_remaining_server_replay() {
    let payload: Vec<u8> = (0..RELIABLE_DOWNLINK_MAX_FRAME_PAYLOAD + 257)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect();
    let mut harness = establish_reliable_downlink();
    let reconnect = interrupt_after_delivering_first_frame(&mut harness, &payload);
    resume_remaining_replay(&mut harness, reconnect, &payload);
}

fn server_with_fencing(offered: bool, last_attempt: Option<u64>) -> DownlinkServer {
    let mut server = DownlinkServer::v9d();
    server.push_data(b"abcdef").unwrap();
    let initial = server
        .begin_attach_with_ack(
            0,
            if offered {
                DownlinkAttachFencing::Offer
            } else {
                DownlinkAttachFencing::Legacy
            },
            Duration::ZERO,
        )
        .unwrap();
    server
        .complete_attach(initial.operation(), AttachOutcome::Ready, Duration::ZERO)
        .unwrap();
    if let Some(attempt) = last_attempt {
        let resume = server
            .begin_attach_with_ack(0, DownlinkAttachFencing::Attempt(attempt), Duration::ZERO)
            .unwrap();
        server
            .complete_attach(resume.operation(), AttachOutcome::Ready, Duration::ZERO)
            .unwrap();
    }
    server
}

#[test]
fn fencing_state_table_validates_before_ack_replay_or_sink_mutation() {
    use DownlinkAttachFencing::{Attempt, Legacy};
    use DownlinkServerError::{FencingNotOffered, FencingRequired, StaleAttempt, ZeroAttempt};

    let cases = [
        (false, None, Legacy, None),
        (true, None, Legacy, None),
        (false, None, Attempt(1), Some(FencingNotOffered)),
        (true, None, Attempt(4), None),
        (true, Some(4), Legacy, Some(FencingRequired)),
        (true, Some(4), Attempt(5), None),
        (
            true,
            Some(4),
            Attempt(4),
            Some(StaleAttempt {
                attempted: 4,
                last_attempt: 4,
            }),
        ),
        (
            true,
            Some(4),
            Attempt(3),
            Some(StaleAttempt {
                attempted: 3,
                last_attempt: 4,
            }),
        ),
        (false, None, Attempt(0), Some(ZeroAttempt)),
        (true, Some(4), Attempt(0), Some(ZeroAttempt)),
    ];
    for (offered, accepted, request, expected) in cases {
        let mut server = server_with_fencing(offered, accepted);
        let previous = server.active_sink();
        let before = server.fencing_state();
        let result = server.begin_attach_with_ack(3, request, Duration::from_secs(1));
        if let Some(error) = expected {
            assert_eq!(result.unwrap_err(), error, "request {request:?}");
            assert_eq!(server.fencing_state(), before);
            assert_eq!(server.active_sink(), previous);
            assert_eq!(server.acknowledged_offset(), 0);
            assert_eq!(server.retained_bytes(), 6);
            assert!(!server.is_closed());
            let live = server.push_data(b"g").unwrap();
            assert_eq!(live.sink(), previous);
            assert_eq!(live.frames()[0].offset(), 6);
            continue;
        }

        let plan = result.unwrap();
        assert_eq!(server.active_sink(), previous);
        assert_eq!(server.acknowledged_offset(), 3);
        assert_eq!(server.retained_bytes(), 3);
        assert_eq!(plan.replay()[0].payload(), b"def");
        assert_eq!(server.fencing_state().offered(), offered);
        match request {
            Attempt(attempt) => {
                assert!(server.fencing_state().required());
                assert_eq!(server.fencing_state().last_attempt(), attempt);
            }
            Legacy => assert_eq!(server.fencing_state(), before),
            DownlinkAttachFencing::Offer => unreachable!(),
        }
        assert_eq!(
            server
                .complete_attach(
                    plan.operation(),
                    AttachOutcome::Ready,
                    Duration::from_secs(1)
                )
                .unwrap(),
            AttachCompletion::Committed {
                sink: plan.sink(),
                replaced: previous
            }
        );
    }
}

#[test]
fn fencing_prepare_failure_consumes_attempt_and_ack_but_keeps_old_sink() {
    let mut server = server_with_fencing(true, None);
    let previous = server.active_sink();
    let prepared = server
        .begin_attach_with_ack(3, DownlinkAttachFencing::Attempt(7), Duration::ZERO)
        .unwrap();
    assert!(server.fencing_state().required());
    assert_eq!(server.fencing_state().last_attempt(), 7);
    assert_eq!(server.acknowledged_offset(), 3);
    assert_eq!(server.retained_bytes(), 3);
    assert_eq!(server.active_sink(), previous);
    assert_eq!(
        server
            .complete_attach(prepared.operation(), AttachOutcome::Failed, Duration::ZERO)
            .unwrap(),
        AttachCompletion::PreservedPrevious {
            sink: previous,
            recovery: None
        }
    );
    assert_eq!(server.push_data(b"ghi").unwrap().sink(), previous);
    assert_eq!(server.fencing_state().last_attempt(), 7);
    assert_eq!(server.acknowledged_offset(), 3);
    assert_eq!(server.retained_bytes(), 6);
    assert_eq!(
        server
            .begin_attach_with_ack(6, DownlinkAttachFencing::Legacy, Duration::ZERO)
            .unwrap_err(),
        DownlinkServerError::FencingRequired
    );
    assert_eq!(
        server
            .begin_attach_with_ack(6, DownlinkAttachFencing::Attempt(7), Duration::ZERO)
            .unwrap_err(),
        DownlinkServerError::StaleAttempt {
            attempted: 7,
            last_attempt: 7
        }
    );
    assert_eq!(server.acknowledged_offset(), 3);
    let retry = server
        .begin_attach_with_ack(3, DownlinkAttachFencing::Attempt(8), Duration::ZERO)
        .unwrap();
    let replay: Vec<u8> = retry
        .replay()
        .iter()
        .flat_map(|slice| slice.payload().iter().copied())
        .collect();
    assert_eq!(replay, b"defghi");
    assert_eq!(server.active_sink(), previous);
    server
        .complete_attach(retry.operation(), AttachOutcome::Ready, Duration::ZERO)
        .unwrap();
    assert_eq!(server.active_sink(), Some(retry.sink()));
}

#[test]
fn fencing_reentrant_prepare_and_late_completion_cannot_consume_or_publish() {
    let mut server = server_with_fencing(true, None);
    let previous = server.active_sink();
    let first = server
        .begin_attach_with_ack(1, DownlinkAttachFencing::Attempt(1), Duration::ZERO)
        .unwrap();
    assert_eq!(
        server
            .begin_attach_with_ack(5, DownlinkAttachFencing::Attempt(2), Duration::ZERO)
            .unwrap_err(),
        DownlinkServerError::AttachInProgress
    );
    assert_eq!(server.fencing_state().last_attempt(), 1);
    assert_eq!(server.acknowledged_offset(), 1);
    assert_eq!(server.retained_bytes(), 5);
    assert_eq!(server.active_sink(), previous);
    // Go permits independent ACK-only trim while candidate I/O owns a snapshot.
    assert_eq!(server.acknowledge_applied(5).unwrap(), 5);
    assert_eq!(first.replay()[0].payload(), b"bcdef");
    server
        .complete_attach(first.operation(), AttachOutcome::Failed, Duration::ZERO)
        .unwrap();
    let second = server
        .begin_attach_with_ack(5, DownlinkAttachFencing::Attempt(2), Duration::ZERO)
        .unwrap();
    assert_eq!(second.sink().get(), first.sink().get() + 1);
    assert_eq!(
        server
            .complete_attach(first.operation(), AttachOutcome::Ready, Duration::ZERO)
            .unwrap_err(),
        DownlinkServerError::StaleAttachOperation
    );
    assert_eq!(server.active_sink(), previous);
    assert_eq!(server.fencing_state().last_attempt(), 2);
    assert_eq!(server.retained_bytes(), 1);
    server
        .complete_attach(second.operation(), AttachOutcome::Ready, Duration::ZERO)
        .unwrap();
    assert_eq!(server.active_sink(), Some(second.sink()));
}

#[test]
fn fencing_rejection_preserves_recovery_deadline_and_offset_precedence() {
    let mut server = server_with_fencing(true, Some(1));
    let RecoveryObservation::Started {
        generation,
        deadline,
    } = server
        .sink_lost(server.active_sink().unwrap(), Duration::ZERO)
        .unwrap()
    else {
        panic!("expected recovery");
    };
    assert_eq!(
        server
            .begin_attach_with_ack(7, DownlinkAttachFencing::Attempt(1), Duration::ZERO)
            .unwrap_err(),
        DownlinkServerError::ResumeOutOfRange {
            requested: 7,
            first: 0,
            next: 6
        }
    );
    assert_eq!(
        server
            .begin_attach_with_ack(5, DownlinkAttachFencing::Attempt(1), deadline)
            .unwrap_err(),
        DownlinkServerError::StaleAttempt {
            attempted: 1,
            last_attempt: 1
        }
    );
    assert_eq!(server.acknowledged_offset(), 0);
    assert_eq!(server.retained_bytes(), 6);
    assert_eq!(server.fencing_state().last_attempt(), 1);
    assert!(!server.is_expired());
    // Valid fencing still cannot pass an expired lifecycle admission gate.
    assert_eq!(
        server
            .begin_attach_with_ack(5, DownlinkAttachFencing::Attempt(2), deadline)
            .unwrap_err(),
        DownlinkServerError::RecoveryExpired
    );
    assert_eq!(server.fencing_state().last_attempt(), 1);
    assert_eq!(server.acknowledged_offset(), 0);
    assert_eq!(server.retained_bytes(), 6);
    assert!(!server.is_expired());
    assert_eq!(
        server.expire_recovery(generation, deadline).unwrap(),
        weneed_transport_core::downlink::RecoveryExpiry::Expired
    );
    assert!(server.is_expired());
    assert_eq!(server.retained_bytes(), 0);
}

#[test]
fn fencing_failed_initial_offer_allows_legacy_resume_until_first_attempt() {
    let mut server = DownlinkServer::v9d();
    let offer = server
        .begin_attach_with_ack(0, DownlinkAttachFencing::Offer, Duration::ZERO)
        .unwrap();
    server
        .complete_attach(offer.operation(), AttachOutcome::Failed, Duration::ZERO)
        .unwrap();
    assert!(server.fencing_state().offered());
    assert!(!server.fencing_state().required());
    let legacy = server
        .begin_attach_with_ack(0, DownlinkAttachFencing::Legacy, Duration::from_secs(1))
        .unwrap();
    server
        .complete_attach(
            legacy.operation(),
            AttachOutcome::Ready,
            Duration::from_secs(1),
        )
        .unwrap();
    assert!(!server.fencing_state().required());
    let attempt = server
        .begin_attach_with_ack(0, DownlinkAttachFencing::Attempt(1), Duration::from_secs(2))
        .unwrap();
    server
        .complete_attach(
            attempt.operation(),
            AttachOutcome::Failed,
            Duration::from_secs(2),
        )
        .unwrap();
    assert!(server.fencing_state().required());
    assert_eq!(server.active_sink(), Some(legacy.sink()));
}
