// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Lifetime of native XHTTP TCP drivers and finite response readers.

use std::future::Future;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::task::JoinSet;
use weneed_reality_server_flight::CancellationToken;

use crate::vless_raw_state::{VlessRawFailure, VlessRawFailureKind, VlessRawPhase};

pub struct XhttpTcpTasks {
    stop: CancellationToken,
    tasks: Mutex<Option<JoinSet<()>>>,
    failed: AtomicBool,
}

impl Default for XhttpTcpTasks {
    fn default() -> Self {
        Self::new()
    }
}

impl XhttpTcpTasks {
    #[must_use]
    pub fn new() -> Self {
        Self {
            stop: CancellationToken::new(),
            tasks: Mutex::new(Some(JoinSet::new())),
            failed: AtomicBool::new(false),
        }
    }

    pub const fn stop(&self) -> &CancellationToken {
        &self.stop
    }

    /// Spawns a background task owned by this XHTTP TCP task set.
    ///
    /// # Errors
    ///
    /// Returns a cancelled failure if the task set has already shut down.
    pub fn launch(
        &self,
        task: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), VlessRawFailure> {
        let mut tasks = self.tasks.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let tasks = tasks.as_mut().ok_or_else(|| {
            VlessRawFailure::new(VlessRawPhase::Connect, VlessRawFailureKind::Cancelled)
        })?;
        while let Some(result) = tasks.try_join_next() {
            if result.is_err() {
                self.failed.store(true, Ordering::Release);
            }
        }
        tasks.spawn(task);
        Ok(())
    }

    pub async fn shutdown(&self, budget: Duration) -> bool {
        self.stop.cancel();
        let tasks = self.tasks.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(mut tasks) = tasks {
            let drain = async {
                while let Some(result) = tasks.join_next().await {
                    if result.is_err() {
                        self.failed.store(true, Ordering::Release);
                    }
                }
            };
            if tokio::time::timeout(budget, drain).await.is_err() {
                self.failed.store(true, Ordering::Release);
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
            }
        }
        !self.failed.load(Ordering::Acquire)
    }
}
