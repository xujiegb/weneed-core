// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only original long-GET acquisition facts, bounded per original receipt.
use super::commands_streaming::{LongGetAdmission, LongGetPermit};
use super::{
    Arc, Future, H2RequestJoinReceipt, H2StreamingOpenError, Instant, Poll, TokioInstant, io,
};
#[derive(Clone)]
pub struct H2LongGetAdmissionFact {
    pub pending: Instant,
    pub state_sampled: Instant,
    pub finished: Option<Instant>,
    pub deadline: Instant,
    pub active: usize,
    pub peer_max: Option<usize>,
    pub closed: bool,
    pub parent_identity: usize,
    pub receipt_identity: usize,
    pub owner_id: u64,
    /// Admission precedes local h2 `send_request`; no stream ID is fabricated.
    pub stream_id: Option<u32>,
    pub result: Option<Result<(), H2StreamingOpenError>>,
    pub dropped: bool,
}

impl std::fmt::Debug for H2LongGetAdmissionFact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2LongGetAdmissionFact")
            .field("pending", &self.pending)
            .field("state_sampled", &self.state_sampled)
            .field("finished", &self.finished)
            .field("deadline", &self.deadline)
            .field("active", &self.active)
            .field("peer_max", &self.peer_max)
            .field("closed", &self.closed)
            .field("parent_identity", &self.parent_identity)
            .field("receipt_identity", &self.receipt_identity)
            .field("owner_id", &self.owner_id)
            .field("stream_id", &self.stream_id)
            .field("result", &self.result)
            .field("dropped", &self.dropped)
            .finish()
    }
}
impl H2RequestJoinReceipt {
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn test_long_get_admission(&self) -> Vec<H2LongGetAdmissionFact> {
        self.0.test_long_get_admission.lock().unwrap().clone()
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub async fn test_wait_long_get_pending(
        &self,
        deadline: Instant,
    ) -> io::Result<H2LongGetAdmissionFact> {
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(fact) = self
                .0
                .test_long_get_admission
                .lock()
                .unwrap()
                .last()
                .cloned()
            {
                if fact.finished.is_none() {
                    return Ok(fact);
                }
                return Err(io::Error::other(
                    "original longGET wait ended before pressure observation",
                ));
            }
            if self.join_outcome().is_some() {
                return Err(io::Error::other(
                    "original request ended before longGET Pending",
                ));
            }
            tokio::time::timeout_at(TokioInstant::from_std(deadline), changed)
                .await
                .map_err(io::Error::other)?;
        }
    }
}
struct Wait {
    receipt: H2RequestJoinReceipt,
    index: Option<usize>,
    done: bool,
}
impl Wait {
    fn pending(&mut self, admission: &LongGetAdmission, deadline: Instant, owner: u64) {
        if self.index.is_some() {
            return;
        }
        let pending = Instant::now();
        let (active, peer_max, closed) = {
            let state = admission
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (state.active, state.peer_max, state.closed)
        };
        let fact = H2LongGetAdmissionFact {
            pending,
            state_sampled: Instant::now(),
            finished: None,
            deadline,
            active,
            peer_max,
            closed,
            parent_identity: Arc::as_ptr(&self.receipt.0.parent) as usize,
            receipt_identity: Arc::as_ptr(&self.receipt.0) as usize,
            owner_id: owner,
            stream_id: None,
            result: None,
            dropped: false,
        };
        let mut facts = self.receipt.0.test_long_get_admission.lock().unwrap();
        if facts.len() == 4 {
            self.receipt.0.test_response_facts.lock().unwrap().overflow = true;
        } else {
            self.index = Some(facts.len());
            facts.push(fact);
        }
        drop(facts);
        self.receipt.0.changed.notify_waiters();
    }
    fn ready(&mut self, result: &Result<LongGetPermit, H2StreamingOpenError>) {
        if let Some(index) = self.index {
            let mut facts = self.receipt.0.test_long_get_admission.lock().unwrap();
            facts[index].finished = Some(Instant::now());
            facts[index].result = Some(result.as_ref().map(|_| ()).map_err(|error| *error));
        }
        self.done = true;
        self.receipt.0.changed.notify_waiters();
    }
}
impl Drop for Wait {
    fn drop(&mut self) {
        if !self.done {
            if let Some(index) = self.index {
                let mut facts = self.receipt.0.test_long_get_admission.lock().unwrap();
                facts[index].finished = Some(Instant::now());
                facts[index].dropped = true;
            }
            self.receipt.0.changed.notify_waiters();
        }
    }
}
pub(super) async fn observe<F>(
    future: F,
    receipt: Option<H2RequestJoinReceipt>,
    admission: &LongGetAdmission,
    deadline: Instant,
    owner: u64,
) -> Result<LongGetPermit, H2StreamingOpenError>
where
    F: Future<Output = Result<LongGetPermit, H2StreamingOpenError>>,
{
    let Some(receipt) = receipt else {
        return future.await;
    };
    let mut wait = Wait {
        receipt,
        index: None,
        done: false,
    };
    let mut future = std::pin::pin!(future);
    std::future::poll_fn(|cx| {
        let result = future.as_mut().poll(cx);
        match &result {
            Poll::Pending => wait.pending(admission, deadline, owner),
            Poll::Ready(result) => wait.ready(result),
        }
        result
    })
    .await
}
