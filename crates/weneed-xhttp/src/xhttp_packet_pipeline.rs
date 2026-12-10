// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Session-owned capacity and failure publication for native packet-up POSTs.

use std::io;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::{Mutex as AsyncMutex, MutexGuard as AsyncMutexGuard};
use tokio::time::Instant;
use weneed_config_adapter::Int32Range;
use weneed_reality_server_flight::CancellationToken;

use crate::xhttp_packet_request::{SystemPacketRequestRandom, sample_post_interval};

#[derive(Clone, Copy)]
pub enum Direction {
    Read,
    Write,
}

pub struct PacketFlights {
    limit: NonZeroUsize,
    state: Mutex<State>,
    cancellation: CancellationToken,
}

#[derive(Default)]
struct State {
    active: usize,
    failure: Option<Arc<io::Error>>,
    read_waiter: Option<Waker>,
    write_waiter: Option<Waker>,
}

impl PacketFlights {
    #[must_use]
    pub fn new(limit: NonZeroUsize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            state: Mutex::new(State::default()),
            cancellation: CancellationToken::new(),
        })
    }

    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancellation
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn observe(&self, direction: Direction, cx: &Context<'_>) -> io::Result<()> {
        let mut state = self.lock();
        state.check()?;
        let waiter = match direction {
            Direction::Read => &mut state.read_waiter,
            Direction::Write => &mut state.write_waiter,
        };
        register(waiter, cx.waker());
        Ok(())
    }

    pub fn reserve(self: &Arc<Self>, cx: &Context<'_>) -> Poll<io::Result<PacketFlight>> {
        let mut state = self.lock();
        state.check()?;
        register(&mut state.write_waiter, cx.waker());
        if state.active == self.limit.get() {
            return Poll::Pending;
        }
        state.active += 1;
        Poll::Ready(Ok(PacketFlight(Arc::clone(self))))
    }

    pub fn drained(&self, cx: &Context<'_>) -> Poll<io::Result<()>> {
        let mut state = self.lock();
        state.check()?;
        if state.active == 0 {
            Poll::Ready(Ok(()))
        } else {
            register(&mut state.write_waiter, cx.waker());
            Poll::Pending
        }
    }

    pub fn fail(&self, error: io::Error) -> io::Error {
        let error = Arc::new(error);
        let (read, write) = {
            let mut state = self.lock();
            if let Some(previous) = &state.failure {
                return io::Error::new(previous.kind(), Arc::clone(previous));
            }
            state.failure = Some(Arc::clone(&error));
            (state.read_waiter.take(), state.write_waiter.take())
        };
        self.cancellation.cancel();
        for waiter in [read, write].into_iter().flatten() {
            waiter.wake();
        }
        io::Error::new(error.kind(), error)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl State {
    fn check(&self) -> io::Result<()> {
        match &self.failure {
            Some(error) => Err(io::Error::new(error.kind(), Arc::clone(error))),
            None => Ok(()),
        }
    }
}

fn register(waiter: &mut Option<Waker>, current: &Waker) {
    match waiter {
        Some(waiter) => waiter.clone_from(current),
        None => *waiter = Some(current.clone()),
    }
}

pub struct PacketFlight(Arc<PacketFlights>);

impl Drop for PacketFlight {
    fn drop(&mut self) {
        let waiter = {
            let mut state = self.0.lock();
            state.active -= 1;
            state.write_waiter.take()
        };
        if let Some(waiter) = waiter {
            waiter.wake();
        }
    }
}

pub struct PostPacing {
    interval: Int32Range,
    next: AsyncMutex<Option<Instant>>,
}

pub struct PostStart<'a> {
    next: AsyncMutexGuard<'a, Option<Instant>>,
    interval: Duration,
}

impl PostPacing {
    #[must_use]
    pub fn new(interval: Int32Range) -> Self {
        Self { interval, next: AsyncMutex::new(None) }
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn ready(&self) -> io::Result<PostStart<'_>> {
        let next = self.next.lock().await;
        if let Some(when) = *next {
            tokio::time::sleep_until(when).await;
        }
        let interval = sample_post_interval(self.interval, &mut SystemPacketRequestRandom::new())
            .map_err(io::Error::other)?;
        Ok(PostStart { next, interval })
    }

    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn ready_before(&self, deadline: Instant) -> io::Result<PostStart<'_>> {
        tokio::time::timeout_at(deadline, self.ready()).await.map_err(|_| io::ErrorKind::TimedOut)?
    }
}

impl PostStart<'_> {
    /// Set the next permissible HEADERS submission time and release the gate.
    pub fn submitted(mut self) {
        *self.next = Some(Instant::now() + self.interval);
    }
}
