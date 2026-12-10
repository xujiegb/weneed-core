// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Original Native command64 primitive with real permits/Pending/authority.
//! No physical parent or application claim is manufactured by this control.
use super::*;
use std::task::Poll;

const HEADER: Duration = Duration::from_secs(8);
#[derive(Clone, Copy, Debug)]
enum End {
    Release,
    RequestCancel,
    ParentCancel,
    Deadline,
    ReceiverClosed,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn native_original_command64_pending_release_cancel_deadline_and_closed() {
    assert_eq!(DEFAULT_COMMAND_CAPACITY, 64);
    for end in ENDINGS {
        let context = ParentCancellation::native(CancellationToken::new());
        let ownership = Arc::new(ParentTaskOwnership::new(context.counters.clone()));
        let (commands, receiver) = mpsc::channel(DEFAULT_COMMAND_CAPACITY);
        let mut receiver = Some(receiver);
        let parent = command_parent(commands, &context, &ownership);
        let request_token = CancellationToken::new();
        let cancellation = H2RequestCancellation::single(request_token.clone())
            .with_authorities([parent.handle.cancellation.clone()]);
        let mut held = (0..DEFAULT_COMMAND_CAPACITY)
            .map(|_| parent.handle.commands.clone().try_reserve_owned().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(parent.handle.commands.capacity(), 0);
        let began = Instant::now();
        let deadline = began + HEADER;
        let mut waiting = Box::pin(reserve_command(&parent, &cancellation, deadline));
        std::future::poll_fn(|cx| {
            assert!(waiting.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        match end {
            End::Release => drop(held.pop()),
            End::RequestCancel => {
                request_token.cancel();
                drop(held.pop());
            }
            End::ParentCancel => {
                context.token.cancel();
                drop(held.pop());
            }
            End::Deadline => (),
            End::ReceiverClosed => drop(receiver.take()),
        }
        let outcome = waiting.await;
        let original_error = outcome.as_ref().err().map(|error| format!("{error:?}"));
        let returned = Instant::now();
        let mut enqueued = 0;
        match (end, outcome) {
            (End::Release, Ok(permit)) => {
                assert_eq!(
                    parent.handle.commands.capacity(),
                    0,
                    "released slot must be held by original returned permit"
                );
                let receipt = H2RequestJoinReceipt::new(ownership.completion.clone());
                let (reply, pending) =
                    response_channel(receipt.clone(), cancellation.clone(), Some(deadline));
                check_command(&parent, &cancellation, deadline).unwrap();
                permit.send(ParentCommand::Streaming(StreamingCommand {
                    request: command_request(),
                    header_deadline: deadline,
                    request_cancellation: Some(cancellation.clone()),
                    reply,
                    preserve_packet_upload_slot: true,
                }));
                let command = receiver.as_mut().unwrap().try_recv().unwrap();
                enqueued = 1;
                assert_received_command(&command, deadline);
                // There is intentionally no peer/driver request task here.
                // Exercise the ORIGINAL unstarted-command cleanup, do not
                // publish a made-up Joined/protocol success receipt.
                command.reject_unstarted();
                assert!(matches!(
                    pending.wait().await,
                    Err(H2StreamingOpenError::ConnectionLost)
                ));
                assert_eq!(
                    receipt.wait_joined().await,
                    H2RequestJoinOutcome::NotStarted
                );
            }
            (End::RequestCancel | End::ParentCancel, Err(PacketPreflightFailure::Cancelled)) => (),
            (End::Deadline, Err(PacketPreflightFailure::Unavailable)) => {
                assert!(returned >= deadline);
            }
            (End::ReceiverClosed, Err(PacketPreflightFailure::Unavailable)) => {
                assert!(parent.handle.commands.is_closed());
            }
            (_, other) => panic!(
                "original Native command result changed: {end:?}, ok={}, error={original_error:?}",
                other.is_ok()
            ),
        }
        if let Some(receiver) = &mut receiver {
            assert!(
                receiver.try_recv().is_err(),
                "cancel/deadline/close late-enqueued a command"
            );
        }
        drop(held);
        drop(receiver);
        context.token.cancel();
        drop(parent);
        ownership.cleanup().await;
        assert_command_owner_counts(&context.counters);
        eprintln!(
            "C55_NATIVE_COMMAND86|end={end:?}|capacity=64|actual_poll_pending=true|began={began:?}|original_deadline={deadline:?}|returned={returned:?}|enqueued={enqueued}|physical_parents=0|request_tasks=0|no_late_handoff=true|all_permits_dropped=true"
        );
    }
}

fn command_parent(
    commands: mpsc::Sender<ParentCommand>,
    context: &ParentCancellation,
    ownership: &Arc<ParentTaskOwnership>,
) -> NativeParent {
    NativeParent {
        handle: ParentHandle {
            commands,
            healthy: Arc::new(AtomicBool::new(true)),
            cancellation: context.token.clone(),
            tls_guard: Arc::new(std::sync::OnceLock::new()),
        },
        ownership: ownership.clone(),
        leases: Arc::default(),
    }
}

fn assert_command_owner_counts(counters: &ParentDriverCounters) {
    assert_eq!(counters.request_tasks_started.load(Ordering::Relaxed), 0);
    assert_eq!(counters.connection_tasks_started.load(Ordering::Relaxed), 0);
    assert_eq!(
        counters.request_owners_created.load(Ordering::Relaxed),
        counters.request_owners_dropped.load(Ordering::Relaxed)
    );
}

fn command_request() -> Request<()> {
    Request::builder()
        .method(Method::GET)
        .uri("https://example.com/native-command86")
        .body(())
        .unwrap()
}

const ENDINGS: [End; 5] = [
    End::Release,
    End::RequestCancel,
    End::ParentCancel,
    End::Deadline,
    End::ReceiverClosed,
];

fn assert_received_command(command: &ParentCommand, deadline: Instant) {
    assert_eq!(command.handshake_deadline(), deadline);
    assert!(
        matches!(command,ParentCommand::Streaming(command) if command.request.uri().path()=="/native-command86")
    );
}
