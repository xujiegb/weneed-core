// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of the existing native-pool tests: expire a real FIFO waiter.

use super::*;

const QUEUED_CALLER_BUDGET: Duration = Duration::from_millis(100);

fn queue_require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(message))
    }
}

fn queue_error(error: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{error:?}"))
}

#[derive(Debug)]
struct QueuedDeadlineOutcome {
    pending: [bool; 3],
    expired_at: Instant,
    deadline: Instant,
    expired_error: PacketPreflightFailure,
    queued_before: H1PacketPoolSnapshot,
    after_expiry: H1PacketPoolSnapshot,
    permits_after_expiry: usize,
    tail_pending_after_holder: bool,
    connection_ids: [u64; 3],
    final_live: H1PacketPoolSnapshot,
}

#[allow(
    clippy::large_futures,
    clippy::too_many_lines,
    reason = "Sequential async queue/deadline test keeps fixture setup and assertions in one test body"
)] // The real three Packet exchanges use the unchanged native commit buffers.
async fn queued_deadline_one(round: u64) -> io::Result<QueuedDeadlineOutcome> {
    let listener = listener(None)?;
    let address = listener.local_addr()?;
    let (pool, platform) = pool(address, 1);
    let payloads = [
        b"original-holder".as_slice(),
        b"first-sibling".as_slice(),
        b"last-sibling".as_slice(),
    ];
    let server = OwnedServer::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut received = Vec::new();
        for sequence in 7..=9 {
            received.push(read_packet(&mut stream).await?);
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{PACKET_ACK_HEADER_NAME}: {sequence}\r\n\r\n"
            );
            stream.write_all(reply.as_bytes()).await?;
            stream.flush().await?;
        }
        let mut trailing = Vec::new();
        stream.read_to_end(&mut trailing).await?;
        Ok::<_, io::Error>((received, trailing))
    });
    let work = async {
        let holder = pool
            .acquire(
                PacketParent::Existing,
                cancellation(),
                None,
                identity(round, 0, AsyncH1RequestRole::Packet),
            )
            .await
            .map_err(queue_error)?;
        let original = holder
            .connection
            .as_ref()
            .ok_or_else(|| io::Error::other("holder had no physical connection"))?
            .id;
        let deadline = Instant::now() + QUEUED_CALLER_BUDGET;
        let mut expiring = Box::pin(pool.acquire(
            PacketParent::Existing,
            cancellation(),
            Some(deadline),
            identity(round, 1, AsyncH1RequestRole::Packet),
        ));
        let mut first = Box::pin(pool.acquire(
            PacketParent::Existing,
            cancellation(),
            None,
            identity(round, 2, AsyncH1RequestRole::Packet),
        ));
        let mut last = Box::pin(pool.acquire(
            PacketParent::Existing,
            cancellation(),
            None,
            identity(round, 3, AsyncH1RequestRole::Packet),
        ));
        let pending = [
            poll_once(expiring.as_mut()).is_pending(),
            poll_once(first.as_mut()).is_pending(),
            poll_once(last.as_mut()).is_pending(),
        ];
        let queued_before = pool.snapshot();
        queue_require(
            pending.into_iter().all(|value| value)
                && queued_before.queued_waiters() == 3
                && queued_before.live_connections() == 1
                && pool.inner.slots.available_permits() == 0,
            "caller deadline did not enter the full pool's actual FIFO queue",
        )?;
        let expired_error = match tokio::time::timeout(TEST_BUDGET, &mut expiring)
            .await
            .map_err(queue_error)?
        {
            Ok(lease) => {
                drop(lease);
                return Err(io::Error::other("queued deadline acquired the held slot"));
            }
            Err(error) => error,
        };
        let expired_at = Instant::now();
        drop(expiring);
        let after_expiry = pool.snapshot();
        let permits_after_expiry = pool.inner.slots.available_permits();
        queue_require(
            expired_at >= deadline
                && expired_error == PacketPreflightFailure::Unavailable
                && after_expiry.queued_waiters() == 2
                && after_expiry.live_connections() == 1
                && after_expiry.connecting() == 0
                && after_expiry.live_requests() == 0
                && permits_after_expiry == 0
                && holder
                    .connection
                    .as_ref()
                    .is_some_and(|connection| connection.id == original),
            "expired waiter changed the original holder, FIFO queue or permit ownership",
        )?;
        let holder_exchange = holder
            .stage_packet(packet(address, 7, payloads[0]))
            .map_err(queue_error)?;
        queue_require(
            holder_exchange.commit().await
                == PacketCommittedOutcome::Response {
                    status: 200,
                    ack: PacketHttpAck::Value(b"7".to_vec()),
                },
            "holder failed after the queued deadline",
        )?;
        let tail_pending_after_holder = poll_once(last.as_mut()).is_pending();
        let first_lease = tokio::time::timeout(TEST_BUDGET, &mut first)
            .await
            .map_err(queue_error)?
            .map_err(queue_error)?;
        drop(first);
        let first_id = first_lease
            .connection
            .as_ref()
            .ok_or_else(|| io::Error::other("first sibling lost connection"))?
            .id;
        queue_require(
            poll_once(last.as_mut()).is_pending(),
            "FIFO tail bypassed the live first sibling",
        )?;
        let first_exchange = first_lease
            .stage_packet(packet(address, 8, payloads[1]))
            .map_err(queue_error)?;
        queue_require(
            first_exchange.commit().await
                == PacketCommittedOutcome::Response {
                    status: 200,
                    ack: PacketHttpAck::Value(b"8".to_vec()),
                },
            "first sibling failed after the queued deadline",
        )?;
        let last_lease = tokio::time::timeout(TEST_BUDGET, &mut last)
            .await
            .map_err(queue_error)?
            .map_err(queue_error)?;
        drop(last);
        let last_id = last_lease
            .connection
            .as_ref()
            .ok_or_else(|| io::Error::other("last sibling lost connection"))?
            .id;
        let last_exchange = last_lease
            .stage_packet(packet(address, 9, payloads[2]))
            .map_err(queue_error)?;
        queue_require(
            last_exchange.commit().await
                == PacketCommittedOutcome::Response {
                    status: 200,
                    ack: PacketHttpAck::Value(b"9".to_vec()),
                },
            "last sibling failed after the queued deadline",
        )?;
        Ok::<_, io::Error>(QueuedDeadlineOutcome {
            pending,
            expired_at,
            deadline,
            expired_error,
            queued_before,
            after_expiry,
            permits_after_expiry,
            tail_pending_after_holder,
            connection_ids: [original, first_id, last_id],
            final_live: pool.snapshot(),
        })
    };
    let work = tokio::time::timeout(TEST_BUDGET, work)
        .await
        .map_err(queue_error)
        .and_then(|result| result);
    pool.cancel();
    let shutdown = pool.shutdown().await;
    let peer = server.finish().await;
    eprintln!(
        "H1_NATIVE_QUEUED_DEADLINE round={round} work={work:?} peer={peer:?} shutdown={shutdown:?} platform={:?} caller_budget_us=100000 pool_acquire_budget_us=10000000",
        platform.report()
    );
    let observed = work?;
    let (received, trailing) = peer?;
    let closed = shutdown.snapshot();
    queue_require(
        observed.pending.into_iter().all(|value| value)
            && observed.expired_at >= observed.deadline
            && observed.expired_error == PacketPreflightFailure::Unavailable
            && observed.queued_before.queued_waiters() == 3
            && observed.after_expiry.queued_waiters() == 2
            && observed.permits_after_expiry == 0
            && observed.after_expiry.deadline_expiries() == 1
            && observed.after_expiry.preflight_failures() == 1
            && observed.after_expiry.cancellations() == 0,
        "queued deadline did not preserve its one raw timeout/failure",
    )?;
    queue_require(
        observed.tail_pending_after_holder
            && observed
                .connection_ids
                .iter()
                .all(|id| *id == observed.connection_ids[0])
            && observed.final_live.queued_waiters() == 0
            && observed.final_live.live_requests() == 0
            && observed.final_live.connects() == 1
            && observed.final_live.requests() == 3
            && observed.final_live.responses() == 3,
        "queued timeout replaced a physical parent or disrupted a sibling",
    )?;
    queue_require(
        received
            == payloads
                .iter()
                .map(|payload| payload.to_vec())
                .collect::<Vec<_>>()
            && trailing.is_empty(),
        "queued timeout changed the three real target payloads",
    )?;
    queue_require(
        closed.lifecycle() == H1PacketPoolLifecycle::Closed
            && closed.live_connections() == 0
            && closed.live_requests() == 0
            && closed.connecting() == 0
            && closed.queued_waiters() == 0
            && pool.inner.slots.available_permits() == 1
            && platform.report().connects_completed() == 1
            && platform.report().failures() == 0,
        "queued timeout did not return all pool/peer owners",
    )?;
    drop(std::net::TcpListener::bind(address)?);
    Ok(observed)
}

#[tokio::test(flavor = "current_thread")]
#[allow(
    clippy::large_futures,
    reason = "Integration test drives full async H1 queue/deadline scenario inline on a test runtime"
)] // Await the unchanged bounded native commit/queue fixture directly.
async fn native_pool_queued_acquire_deadline_preserves_holder_fifo_siblings_and_permits() {
    let mut outcomes = Vec::new();
    for round in 0..REPEATS {
        outcomes.push(queued_deadline_one(round).await);
    }
    assert!(
        outcomes.iter().all(Result::is_ok),
        "queued acquire deadline failed after all repeats cleaned up: {outcomes:?}"
    );
}
