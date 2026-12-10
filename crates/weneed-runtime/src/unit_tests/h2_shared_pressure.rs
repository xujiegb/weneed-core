// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::type_complexity,
    reason = "Finite integration fixture keeps original peer/task ownership and failure cleanup visible together"
)]
//! Draft test-only pressure operations. They execute real transport work on a
//! supplied running Core; they do not by themselves certify the six groups.
use crate::reality_async::{EstablishedRealityAsyncStream, SharedRealityEvent};
use bytes::Bytes;
use std::future::poll_fn;
use std::io;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::Instant;
use tokio::sync::oneshot;

pub(crate) const PRESSURE_LANES: usize = 12;
pub(crate) const LANES_PER_CLASS: usize = 4;

#[derive(Clone, Copy, Debug)]
pub(crate) struct SharedCoordinate {
    pub(crate) concurrency: usize,
    pub(crate) group: usize,
}
impl SharedCoordinate {
    pub(crate) fn environment() -> io::Result<Self> {
        let parse = |key| {
            std::env::var(key)
                .map_err(io::Error::other)?
                .parse::<usize>()
                .map_err(io::Error::other)
        };
        let value = Self {
            concurrency: parse("WENEED_H2_SHARED_C")?,
            group: parse("WENEED_H2_SHARED_GROUP")?,
        };
        if ![100, 1000].contains(&value.concurrency) || !(1..=3).contains(&value.group) {
            return Err(io::Error::other(
                "shared coordinate is outside C100/C1000 x groups1..3",
            ));
        }
        Ok(value)
    }
}

#[derive(Debug)]
pub(crate) struct RealityPressureReport {
    pub(crate) began: Instant,
    pub(crate) authenticated: Instant,
    pub(crate) protocol_finished: Instant,
    pub(crate) observations: Vec<SharedRealityEvent>,
    pub(crate) flow_events: Vec<FlowEvent>,
}

/// Finite valid H2 traffic on the authenticated connection, with no fake XHTTP
/// application or extra SOCKS session. The connection is polled in this SAME
/// pressure future; drop of the original Ping/SendRequest handles allows its
/// original driver to finish. No connection-driver child task is spawned.
pub(crate) async fn h2_ping_exchange(
    mut stream: EstablishedRealityAsyncStream,
    protocol_done: oneshot::Sender<()>,
    peer_done: oneshot::Receiver<()>,
    client_done: oneshot::Sender<()>,
) -> io::Result<Vec<FlowEvent>> {
    let (sender, mut connection) = h2::client::handshake(&mut stream)
        .await
        .map_err(io::Error::other)?;
    let mut ping = connection
        .ping_pong()
        .ok_or_else(|| io::Error::other("missing H2 ping owner"))?;
    // Keep this original connection alive until the peer's explicit graceful
    // shutdown after the real PONG. Dropping the final sender here otherwise
    // makes an idle client close before the peer can finish its own driver.
    let keepalive = sender.clone();
    let operation = async move {
        ping.ping(h2::Ping::opaque())
            .await
            .map_err(io::Error::other)?;
        drop(ping);
        drop(sender);
        protocol_done
            .send(())
            .map_err(|()| io::Error::other("peer protocol completion receiver dropped"))?;
        Ok::<_, io::Error>(())
    };
    let (operation, driver) = tokio::join!(operation, connection);
    drop(keepalive);
    eprintln!("H2_SHARED_PING_DRIVER|operation={operation:?}|driver={driver:?}");
    operation?;
    driver.map_err(io::Error::other)?;
    client_done
        .send(())
        .map_err(|()| io::Error::other("peer lost client driver receipt"))?;
    // A local h2 terminal does not prove that the peer driver has finished
    // flushing its own GOAWAY/TLS close. Retain the original socket until its
    // exact peer receipt; the caller's original round deadline covers this.
    peer_done.await.map_err(io::Error::other)?;
    drop(stream);
    Ok(Vec::new())
}

#[derive(Clone, Debug)]
pub(crate) enum FlowEvent {
    Connection {
        at: Instant,
        round: usize,
        local: std::net::SocketAddr,
        peer: std::net::SocketAddr,
    },
    SendBegin {
        at: Instant,
        stream: u32,
    },
    CapacityPending {
        at: Instant,
        stream: u32,
        available: usize,
        sent: usize,
    },
    CapacityReady {
        at: Instant,
        stream: u32,
        available: usize,
    },
    SendEnd {
        at: Instant,
        stream: u32,
        sent: usize,
    },
    PeerCreditHeld {
        at: Instant,
        stream: u32,
        received: usize,
        available: isize,
        used: usize,
    },
    PeerCreditReleased {
        at: Instant,
        stream: u32,
        released: usize,
        available: isize,
        used: usize,
    },
    PeerEof {
        at: Instant,
        stream: u32,
        received: usize,
    },
}

#[derive(Default)]
pub(crate) struct FlowTrace(Mutex<Vec<FlowEvent>>);
impl FlowTrace {
    fn record(&self, event: FlowEvent) -> io::Result<()> {
        let mut events = self
            .0
            .lock()
            .map_err(|_| io::Error::other("flow trace poisoned"))?;
        if events.len() == 4096 {
            return Err(io::Error::other("flow trace capacity overflow"));
        }
        events.push(event);
        Ok(())
    }
    pub(crate) fn snapshot(&self) -> Vec<FlowEvent> {
        self.0.lock().unwrap().clone()
    }
}

/// Writes real DATA without altering SETTINGS or peer credit. Pending is
/// recorded only when h2's original `SendStream::poll_capacity` returns Pending.
pub(crate) async fn send_flow_pressure(
    mut stream: h2::SendStream<Bytes>,
    trace: Arc<FlowTrace>,
    mut pending: Option<oneshot::Sender<u32>>,
) -> io::Result<()> {
    static PAYLOAD: [u8; 16 * 1024] = [0xA7; 16 * 1024];
    const TOTAL: usize = 2 * 1024 * 1024;
    let id = stream.stream_id().as_u32();
    let mut sent = 0;
    let mut resumed_recorded = false;
    trace.record(FlowEvent::SendBegin {
        at: Instant::now(),
        stream: id,
    })?;
    while sent < TOTAL {
        let requested = PAYLOAD.len().min(TOTAL - sent);
        stream.reserve_capacity(requested);
        let capacity = poll_fn(|cx| match stream.poll_capacity(cx) {
            Poll::Pending => {
                // Do not mistake an early send-buffer scheduling Pending for
                // exhausted original 1MiB peer window. The peer independently
                // confirms receiving/withholding this same full window.
                if sent >= 1024 * 1024
                    && let Some(notice) = pending.take()
                {
                    if let Err(error) = trace.record(FlowEvent::CapacityPending {
                        at: Instant::now(),
                        stream: id,
                        available: stream.capacity(),
                        sent,
                    }) {
                        return Poll::Ready(Err(error));
                    }
                    let _ = notice.send(id);
                }
                Poll::Pending
            }
            Poll::Ready(Some(Ok(capacity))) if capacity > 0 => Poll::Ready(Ok(capacity)),
            Poll::Ready(Some(Err(error))) => Poll::Ready(Err(io::Error::other(error))),
            Poll::Ready(_) => Poll::Ready(Err(io::Error::other(
                "flow stream ended or yielded zero credit",
            ))),
        })
        .await?;
        if pending.is_none() && !resumed_recorded {
            trace.record(FlowEvent::CapacityReady {
                at: Instant::now(),
                stream: id,
                available: capacity,
            })?;
            resumed_recorded = true;
        }
        let count = capacity.min(requested);
        sent += count;
        stream
            .send_data(Bytes::from_static(&PAYLOAD[..count]), sent == TOTAL)
            .map_err(io::Error::other)?;
    }
    trace.record(FlowEvent::SendEnd {
        at: Instant::now(),
        stream: id,
        sent,
    })?;
    if pending.is_some() {
        return Err(io::Error::other("no real capacity Pending was observed"));
    }
    Ok(())
}

/// Dedicated real peer side: hold received credit, not a replacement client
/// timer. The coordinator may release ONLY after the client recorded genuine
/// capacity Pending and normal controller checks overlapped the hold.
pub(crate) async fn receive_flow_pressure(
    mut stream: h2::RecvStream,
    trace: Arc<FlowTrace>,
    held: oneshot::Sender<u32>,
    release: oneshot::Receiver<()>,
) -> io::Result<()> {
    let id = stream.stream_id().as_u32();
    let mut total = 0;
    // Drain exactly the original P01 stream/connection window without returning
    // any credit. SETTINGS are supplied unchanged by the real peer owner.
    while total < 1024 * 1024 {
        let chunk = stream
            .data()
            .await
            .ok_or_else(|| io::Error::other("flow body missing"))?
            .map_err(io::Error::other)?;
        if chunk.iter().any(|byte| *byte != 0xA7) {
            return Err(io::Error::other("flow payload mismatch"));
        }
        total += chunk.len();
        drop(chunk);
    }
    let available = stream.flow_control().available_capacity();
    let used = stream.flow_control().used_capacity();
    if total != 1024 * 1024 || available != 0 || used != total {
        return Err(io::Error::other(
            "original peer 1MiB window was not actually exhausted",
        ));
    }
    trace.record(FlowEvent::PeerCreditHeld {
        at: Instant::now(),
        stream: id,
        received: total,
        available,
        used,
    })?;
    held.send(id)
        .map_err(|_| io::Error::other("peer credit observer closed"))?;
    release.await.map_err(io::Error::other)?;
    stream
        .flow_control()
        .release_capacity(total)
        .map_err(io::Error::other)?;
    let available = stream.flow_control().available_capacity();
    let used = stream.flow_control().used_capacity();
    trace.record(FlowEvent::PeerCreditReleased {
        at: Instant::now(),
        stream: id,
        released: total,
        available,
        used,
    })?;
    while let Some(chunk) = stream.data().await {
        let chunk = chunk.map_err(io::Error::other)?;
        if chunk.iter().any(|byte| *byte != 0xA7) {
            return Err(io::Error::other("flow payload mismatch"));
        }
        let size = chunk.len();
        total += size;
        drop(chunk);
        stream
            .flow_control()
            .release_capacity(size)
            .map_err(io::Error::other)?;
    }
    trace.record(FlowEvent::PeerEof {
        at: Instant::now(),
        stream: id,
        received: total,
    })?;
    if total != 2 * 1024 * 1024 {
        return Err(io::Error::other("incomplete flow pressure bytes"));
    }
    Ok(())
}
