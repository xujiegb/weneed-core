// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real session controls for caller authority and foreground waiter ownership.
//! The sibling harness owns the original Reality/H2 peers and all cleanup.
use super::normal_close155_session::{
    Ready155, SessionControl155, complete_application155, run_control155,
};
use super::*;

fn normal_job_pending(session: &SessionShared) -> io::Result<()> {
    require(
        session.test_close_jobs() == (1, 1)
            && !session.closed.load(Ordering::Acquire)
            && !session.local.is_cancelled()
            && !session.cancellation.is_cancelled(),
        "normal close must own one pending job without cancelling original authorities",
    )
}

#[derive(Debug)]
struct CallerAfterNormal;

impl SessionControl155 for CallerAfterNormal {
    async fn control<'a>(&'a mut self, ready: &'a mut Ready155) -> io::Result<()> {
        complete_application155(ready).await?;
        let session = Arc::clone(&ready.session);
        let (mut entered, release) = session.test_hold_close_job();
        let mut closing = std::pin::pin!(ready.writer.close_write());
        let normal = tokio::select! {
            value = &mut entered => value.map_err(fail)?,
            result = &mut closing => return Err(fail(format!("close completed before original job gate: {result:?}"))),
        };
        require(
            normal,
            "completed real application did not qualify normal close",
        )?;
        normal_job_pending(&session)?;
        // This is the original caller token supplied to endpoint.begin. No
        // local abort, endpoint shutdown or gate release causes this fact.
        ready.caller.cancel();
        require(
            ready.caller.is_cancelled() && session.cancellation.is_cancelled(),
            "normal winner masked the original caller cancellation authority",
        )?;
        require(
            session.test_close_jobs() == (1, 1)
                && !session.closed.load(Ordering::Acquire)
                && !session.local.is_cancelled(),
            "caller cancellation substituted local abort or a second close job",
        )?;
        release
            .send(())
            .map_err(|()| fail("original close job dropped its gate"))?;
        closing.await?;
        require(
            session.closed.load(Ordering::Acquire) && session.test_close_jobs() == (1, 1),
            "caller cancellation did not converge through the original unique close job",
        )
    }
}

#[derive(Debug)]
struct DroppedForegroundWaiter;

impl SessionControl155 for DroppedForegroundWaiter {
    async fn control<'a>(&'a mut self, ready: &'a mut Ready155) -> io::Result<()> {
        complete_application155(ready).await?;
        let session = Arc::clone(&ready.session);
        let (mut entered, release) = session.test_hold_close_job();
        {
            let mut closing = std::pin::pin!(ready.writer.close_write());
            let normal = tokio::select! {
                value = &mut entered => value.map_err(fail)?,
                result = &mut closing => return Err(fail(format!("close completed before original job gate: {result:?}"))),
            };
            require(
                normal,
                "completed real application did not qualify normal close",
            )?;
            normal_job_pending(&session)?;
        } // Drop the real foreground future, including its original writer borrow.
        normal_job_pending(&session)?;
        require(
            !ready.caller.is_cancelled(),
            "dropping a close waiter cancelled the original caller",
        )?;
        release
            .send(())
            .map_err(|()| fail("dropping waiter also dropped owned close job"))?;
        // Observe the existing owned job; do not invoke retire/close again to
        // rescue a dropped job or create another owner.
        session.wait_closed().await?;
        let read = session
            .read
            .lock()
            .map_err(|_| fail("read owner mutex poisoned"))?;
        require(
            session.closed.load(Ordering::Acquire)
                && session.test_close_jobs() == (1, 1)
                && !read.busy
                && read.state.is_none(),
            "foreground waiter drop stranded original reader/close ownership",
        )
    }
}

#[test]
fn native_h2_normal_close_preserves_late_original_caller_cancellation() -> io::Result<()> {
    run_control155(CallerAfterNormal)
}

#[test]
fn native_h2_normal_close_foreground_waiter_drop_preserves_owned_cleanup() -> io::Result<()> {
    run_control155(DroppedForegroundWaiter)
}
