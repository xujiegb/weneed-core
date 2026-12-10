// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Nonblocking client-side observation gates. The normal 1ms record collection
//! and 100ms resource observations continue while the supervisor holds a gate.

use std::io;
use std::time::{Duration, Instant};

use weneed_runtime::{CoreControl, CoreNativeSocksSnapshot};

use super::common::memory_experiment::{self, Gate};
use super::common::{ClientMode, Context, Control, Role, failure};
use super::reports::{self, H1ResourceSamples, SessionRecords};

pub struct Observation {
    gate: Option<Gate>,
    next_wave: usize,
    started_released: bool,
    drained_published: bool,
    complete: bool,
    drain_started: Option<Instant>,
}

impl Observation {
    pub fn new(context: &Context, records: &SessionRecords) -> io::Result<Option<Self>> {
        if !memory_experiment::enabled(context) {
            return Ok(None);
        }
        Ok(Some(Self {
            gate: Some(Gate::new(
                context,
                "started",
                &format!(
                    "core_alive=true|business_completed=0|listening=true|{}",
                    records.memory_retention_fields()
                ),
            )?),
            next_wave: 0,
            started_released: false,
            drained_published: false,
            complete: false,
            drain_started: None,
        }))
    }

    pub fn complete(&self) -> bool {
        self.complete
    }

    pub fn poll(
        &mut self,
        context: &Context,
        control: &Control,
        core: &CoreControl,
        records: &SessionRecords,
        resources: &mut H1ResourceSamples,
    ) -> io::Result<()> {
        if self.complete {
            return Ok(());
        }
        if let Some(gate) = &self.gate {
            if !gate.poll(context, control)? {
                return Ok(());
            }
            self.gate = None;
            if !self.started_released {
                self.started_released = true;
            } else if self.drained_published {
                self.complete = true;
                return Ok(());
            } else {
                self.next_wave += 1;
                self.drain_started = None;
            }
        }
        if self.next_wave == context.config.waves {
            Self::boundary(context, "drained", core, resources);
            self.gate = Some(Gate::new(
                context,
                "drained",
                &format!(
                    "core_alive=true|business_completed={}|final_business_drain=true|{}",
                    context.config.sessions(),
                    records.memory_retention_fields()
                ),
            )?);
            self.drained_published = true;
            return Ok(());
        }
        let completed_stage = memory_experiment::segment_stage(self.next_wave, "complete");
        if !memory_experiment::marker_exists(context, Role::Generator, &completed_stage)? {
            return Ok(());
        }
        let observed = *self.drain_started.get_or_insert_with(Instant::now);
        if observed.elapsed() >= Duration::from_secs(10) {
            return Err(failure(
                "memory segment did not reach its actual resource drain boundary in 10s",
            ));
        }
        if !memory_experiment::marker_exists(context, Role::Server, &completed_stage)?
            || !memory_experiment::marker_exists(context, Role::Target, &completed_stage)?
        {
            return Ok(());
        }
        let expected = context.config.wave_start(self.next_wave)
            + context.config.wave_concurrency(self.next_wave);
        let Some(h1) = core.h1_client_resources() else {
            return Err(failure("H1 memory boundary snapshot is unavailable"));
        };
        if h1.connecting != 0 || h1.live_requests != 0 || h1.queued_waiters != 0 {
            return Ok(());
        }
        let (record_count, _) = records.memory_counts();
        let native = core.native_socks_snapshot();
        if context.config.client_mode == ClientMode::NativeAsync
            && !native_drained(native.as_ref(), records, expected)?
        {
            return Ok(());
        }
        if core.status().shutdown_requested() || core.status().terminal_report_available() {
            return Err(failure("Core stopped during persistent memory observation"));
        }
        let stage = memory_experiment::segment_stage(self.next_wave, "drained");
        Self::boundary(context, &stage, core, resources);
        let local = native.map_or_else(
            || "local_session_owner_available=false|native_records_observed=not_applicable|native_reserved_active=not_applicable|native_reserved_handshakes=not_applicable".to_owned(),
            |s| format!("local_session_owner_available=true|native_records_observed={record_count}|native_reserved_active={}|native_reserved_handshakes={}", s.reserved_active, s.reserved_handshakes),
        );
        self.gate = Some(Gate::new(
            context,
            &stage,
            &format!(
                "core_alive=true|segment={}|segment_sessions={}|business_completed={expected}|remote_completed={expected}|h1_live_requests=0|h1_connecting=0|h1_queued_waiters=0|{local}|{}",
                self.next_wave + 1,
                context.config.wave_concurrency(self.next_wave),
                records.memory_retention_fields()
            ),
        )?);
        Ok(())
    }

    fn boundary(
        context: &Context,
        stage: &str,
        core: &CoreControl,
        resources: &mut H1ResourceSamples,
    ) {
        resources.sample(context, stage, core);
        if let Some(snapshot) = core.native_socks_snapshot() {
            reports::emit_snapshot(context, stage, &snapshot);
        }
    }
}

fn native_drained(
    snapshot: Option<&CoreNativeSocksSnapshot>,
    records: &SessionRecords,
    expected: usize,
) -> io::Result<bool> {
    let s = snapshot.ok_or_else(|| failure("Native memory owner snapshot is unavailable"))?;
    if s.records_dropped != 0
        || s.task_panics != 0
        || s.tasks_aborted != 0
        || s.session_errors != 0
        || s.close_errors != 0
        || s.owner_panics != 0
        || s.accept_failures != 0
        || s.cancelled != 0
        || s.blocked != 0
    {
        return Err(failure("Native memory segment has a product error"));
    }
    // A listening accept future owns up to one reserved permit of each kind
    // even at zero business load. These are not live sessions.
    Ok(s.active == 0
        && s.handshakes == 0
        && s.sockets == 0
        && s.frontend_tasks == 0
        && s.session_future_bytes == 0
        && s.reserved_active <= 1
        && s.reserved_handshakes <= 1
        && s.tasks_started == expected
        && s.tasks_finished == expected
        && s.tasks_joined == expected
        && s.reports_completed == expected
        && s.accepted == expected
        && records.memory_counts() == (expected, expected)
        && s.driver.sessions == 0
        && s.driver.tasks == 0
        && s.driver.admissions == 0
        && s.driver.timer_subscriptions == 0
        && s.auth.queued == 0
        && s.auth.active == 0)
}
