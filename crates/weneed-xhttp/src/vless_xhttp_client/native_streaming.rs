// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use weneed_config_adapter::{NativeXmuxCapacity, NativeXmuxPlan, NativeXmuxRange};

use crate::{H2XmuxError, RealityH2PacketParentPool};

pub(super) struct StreamingPool {
    max_connections: u32,
    scale_up: u32,
    max_inflight_requests: u32,
    requests_per_flow: u32,
    config: NativeXmuxPlan,
    factory: Box<dyn Fn() -> RealityH2PacketParentPool + Send + Sync>,
    entries: Mutex<Vec<Entry>>,
}

struct Entry {
    connection: Arc<Connection>,
    remaining_uses: Option<u32>,
    remaining_requests: Option<u32>,
    reusable_until: Option<Instant>,
}

struct Connection {
    pool: RealityH2PacketParentPool,
    active_flows: AtomicU32,
}

pub(super) struct StreamLease {
    upload: StreamSlot,
    download: Option<StreamSlot>,
}

struct StreamSlot(Arc<Connection>);

impl StreamLease {
    pub(super) fn pool(&self) -> &RealityH2PacketParentPool {
        &self.upload.0.pool
    }

    pub(super) fn download_pool(&self) -> Option<&RealityH2PacketParentPool> {
        self.download.as_ref().map(|slot| &slot.0.pool)
    }

    pub(super) fn attach_download(&mut self, download: Self) {
        debug_assert!(self.download.is_none() && download.download.is_none());
        self.download = Some(download.upload);
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.0.active_flows.fetch_sub(1, Ordering::AcqRel);
    }
}

impl StreamingPool {
    pub(super) fn new(
        config: NativeXmuxPlan,
        max_connections: u32,
        requests_per_flow: u32,
        factory: impl Fn() -> RealityH2PacketParentPool + Send + Sync + 'static,
    ) -> Result<Self, H2XmuxError> {
        let NativeXmuxCapacity::Multiplexed {
            max_streams_per_connection,
            ..
        } = config.capacity
        else {
            return Err(H2XmuxError::ClientUnavailable);
        };
        Ok(Self {
            max_connections,
            scale_up: sample(config.scale_up_streams)?,
            max_inflight_requests: max_streams_per_connection,
            requests_per_flow,
            config,
            factory: Box::new(factory),
            entries: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn acquire(&self) -> Result<StreamLease, H2XmuxError> {
        let mut entries = self
            .entries
            .lock()
            .map_err(|_| H2XmuxError::StatePoisoned)?;
        let now = Instant::now();
        entries.retain(|entry| {
            entry.reusable_until.is_none_or(|deadline| now < deadline)
                && entry.remaining_uses != Some(0)
                && entry
                    .remaining_requests
                    .is_none_or(|left| left >= self.requests_per_flow)
        });
        let upload = self.reserve(&mut entries, now)?;
        let download = if self.config.split_across_connections {
            match self.reserve(&mut entries, now) {
                Ok(index) => {
                    let entry = entries.get(index).ok_or(H2XmuxError::ClientUnavailable)?;
                    Some(StreamSlot(Arc::clone(&entry.connection)))
                }
                Err(error) => {
                    if let Some(entry) = entries.get_mut(upload) {
                        entry.connection.active_flows.fetch_sub(1, Ordering::AcqRel);
                        if let Some(remaining) = &mut entry.remaining_uses {
                            *remaining += 1;
                        }
                        if let Some(remaining) = &mut entry.remaining_requests {
                            *remaining += self.requests_per_flow;
                        }
                    }
                    return Err(error);
                }
            }
        } else {
            None
        };
        let upload_entry = entries.get(upload).ok_or(H2XmuxError::ClientUnavailable)?;
        Ok(StreamLease {
            upload: StreamSlot(Arc::clone(&upload_entry.connection)),
            download,
        })
    }

    fn reserve(&self, entries: &mut Vec<Entry>, now: Instant) -> Result<usize, H2XmuxError> {
        let least_loaded = entries
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                let active = entry.connection.active_flows.load(Ordering::Acquire);
                let requests = (u64::from(active) + 1) * u64::from(self.requests_per_flow);
                (self.max_inflight_requests == 0
                    || requests <= u64::from(self.max_inflight_requests))
                .then_some((active, index))
            })
            .min();
        let pool_has_room =
            self.max_connections == 0 || entries.len() < self.max_connections as usize;
        let prefer_new =
            least_loaded.is_none_or(|(active, _)| self.scale_up > 0 && active >= self.scale_up);
        let index = if pool_has_room && prefer_new {
            entries.push(self.create_entry(now)?);
            entries.len() - 1
        } else {
            least_loaded.ok_or(H2XmuxError::ClientUnavailable)?.1
        };
        let entry = entries
            .get_mut(index)
            .ok_or(H2XmuxError::ClientUnavailable)?;
        entry
            .connection
            .active_flows
            .try_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                active.checked_add(1)
            })
            .map_err(|_| H2XmuxError::CounterOverflow)?;
        if let Some(remaining) = &mut entry.remaining_uses {
            *remaining -= 1;
        }
        if let Some(remaining) = &mut entry.remaining_requests {
            *remaining -= self.requests_per_flow;
        }
        Ok(index)
    }

    fn create_entry(&self, now: Instant) -> Result<Entry, H2XmuxError> {
        let reuse = sample(self.config.max_reuse_times)?;
        let requests = sample(self.config.max_requests)?;
        if requests != 0 && requests < self.requests_per_flow {
            return Err(H2XmuxError::ClientUnavailable);
        }
        let seconds = sample(self.config.max_reusable_secs)?;
        let reusable_until = if seconds == 0 {
            None
        } else {
            Some(
                now.checked_add(Duration::from_secs(u64::from(seconds)))
                    .ok_or(H2XmuxError::DeadlineOverflow)?,
            )
        };
        Ok(Entry {
            connection: Arc::new(Connection {
                pool: (self.factory)(),
                active_flows: AtomicU32::new(0),
            }),
            remaining_uses: (reuse != 0).then_some(reuse),
            remaining_requests: (requests != 0).then_some(requests),
            reusable_until,
        })
    }
}

/// Samples both endpoints using an unbiased rejection step on a CSPRNG word.
///
/// # Errors
///
/// Returns `H2XmuxError` if validation, state transition, or transport execution fails.
pub fn sample(range: NativeXmuxRange) -> Result<u32, H2XmuxError> {
    let (min, max) = range.bounds();
    if min == max {
        return Ok(min);
    }
    let width = u64::from(max - min) + 1;
    let accepted = (1u64 << 32) / width * width;
    loop {
        let mut bytes = [0; 4];
        aws_lc_rs::rand::fill(&mut bytes).map_err(|_| H2XmuxError::RandomUnavailable)?;
        let sample = u64::from(u32::from_ne_bytes(bytes));
        if sample < accepted {
            let offset =
                u32::try_from(sample % width).map_err(|_| H2XmuxError::RandomUnavailable)?;
            return Ok(min + offset);
        }
    }
}
