// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Bounded product observations remain separate from generator application proof.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io;
use std::time::{Duration, Instant};

use weneed_runtime::{
    AsyncSocksSessionTermination, CoreControl, CoreNativeSocksReport, CoreNativeSocksSessionRecord,
    CoreNativeSocksSnapshot, CoreRunReport, PlatformNetwork, SocksRelayDirection,
    VlessPayloadProgress, VlessPayloadWriteFailure, VlessXhttpH1AsyncPacketCounters,
    VlessXhttpH1ResourceSnapshot, VlessXhttpPacketAckCapability,
};
use weneed_socks_wire::SocksReplyCode;

use super::common::{self, Context, RoundSummary, TARGET_READY, emit, failure};

pub struct H1ResourceSamples {
    origin: Instant,
    count: usize,
    missing: usize,
    previous_start_us: Option<u128>,
    maximum_interval_us: u128,
    peak: VlessXhttpH1ResourceSnapshot,
    terminal: Option<VlessXhttpH1ResourceSnapshot>,
}

impl H1ResourceSamples {
    pub fn new(origin: Instant) -> Self {
        Self {
            origin,
            count: 0,
            missing: 0,
            previous_start_us: None,
            maximum_interval_us: 0,
            peak: VlessXhttpH1ResourceSnapshot::default(),
            terminal: None,
        }
    }

    pub fn sample(&mut self, context: &Context, stage: &str, core: &CoreControl) {
        let started_us = self.origin.elapsed().as_micros();
        let snapshot = core.h1_client_resources();
        let finished_us = self.origin.elapsed().as_micros();
        self.count += 1;
        if let Some(previous) = self.previous_start_us {
            self.maximum_interval_us = self.maximum_interval_us.max(started_us - previous);
        }
        self.previous_start_us = Some(started_us);
        self.terminal = snapshot;
        if let Some(s) = snapshot {
            self.peak.live_pools = self.peak.live_pools.max(s.live_pools);
            self.peak.live_connections = self.peak.live_connections.max(s.live_connections);
            self.peak.connecting = self.peak.connecting.max(s.connecting);
            self.peak.live_requests = self.peak.live_requests.max(s.live_requests);
            self.peak.queued_waiters = self.peak.queued_waiters.max(s.queued_waiters);
        } else {
            self.missing += 1;
        }
        emit(
            context,
            "H1_RESOURCES",
            &format!(
                "entry=corehost_socks|stage={stage}|sample={}|core_origin_us={}|timing_origin=core_prepare_begin|sample_start_us={started_us}|sample_end_us={finished_us}|requested_interval_us=100000|available={}|aggregation=live_pool_totals_within_observation_window|{}",
                self.count,
                self.origin
                    .saturating_duration_since(context.config.epoch)
                    .as_micros(),
                snapshot.is_some(),
                h1_resource_fields("", snapshot),
            ),
        );
        emit_memory(context, stage, self.count, Some(core));
    }

    pub fn append_summary(&self, summary: &mut RoundSummary, report: &CoreRunReport) {
        let terminal = report.h1_client_resources();
        let clean = self.count >= 3
            && self.missing == 0
            && terminal == Some(VlessXhttpH1ResourceSnapshot::default())
            && self.terminal == terminal;
        summary.clean &= clean;
        summary.failure += usize::from(!clean);
        let _ = write!(
            summary.extra,
            "|client_h1_resource_samples={}|client_h1_resource_missing={}|client_h1_resource_interval_max_us={}|client_h1_resource_terminal_available={}|client_h1_resource_terminal_matches={}|client_h1_resource_cleanup_clean={clean}|client_h1_resource_peak_scope=maximum_observed_aggregate_live_sample|{}|{}",
            self.count,
            self.missing,
            self.maximum_interval_us,
            terminal.is_some(),
            self.terminal == terminal,
            h1_resource_fields("client_h1_", terminal),
            h1_resource_fields("client_h1_sampled_peak_", Some(self.peak)),
        );
    }
}

pub fn emit_memory(context: &Context, stage: &str, sample: usize, core: Option<&CoreControl>) {
    let started_us = context.config.epoch.elapsed().as_micros();
    let snapshot = core.and_then(CoreControl::native_socks_memory_snapshot);
    let finished_us = context.config.epoch.elapsed().as_micros();
    let availability = if context.config.client_mode == common::ClientMode::Sync {
        "not_applicable"
    } else if core.is_none() {
        "not_created"
    } else if snapshot.is_some() {
        "observed"
    } else {
        "missing"
    };
    let mut fields = format!(
        "entry=corehost_socks|stage={stage}|sample={sample}|available={}|availability_reason={availability}|control_owner_retained={}|sample_start_us={started_us}|sample_end_us={finished_us}|timing_origin=process_epoch|storage_scope=container_request_bytes_not_allocator_commit_or_working_set",
        snapshot.is_some(),
        core.is_some()
    );
    macro_rules! values {
        ($($name:ident),+ $(,)?) => {
            $(match snapshot {
                Some(s) => { let _ = write!(fields, "|{}={}", stringify!($name), s.$name); }
                None => fields.push_str(concat!("|", stringify!($name), "=unavailable")),
            })+
        };
    }
    values!(
        record_bytes,
        report_bytes,
        observer_bytes,
        observation_state_bytes,
        queue_limit,
        queue_len,
        queue_capacity,
        queue_capacity_bytes,
        queue_initial_capacity_bytes,
        queue_len_peak,
        queue_capacity_peak,
        queue_string_len_bytes,
        queue_string_capacity_bytes,
        queue_string_capacity_bytes_peak,
        queue_growth_events,
        queue_growth_existing_records_upper_bound,
        drain_calls,
        drain_nonempty_calls,
        drained_records,
        last_drain_len,
        last_drain_capacity,
        last_drain_capacity_bytes,
        drain_capacity_bytes_total,
        drain_capacity_bytes_peak,
        drained_string_len_bytes_total,
        drained_string_capacity_bytes_total,
        drain_record_move_bytes_total,
        record_storage_transfer_events
    );
    for (name, value) in [
        (
            "allocator_actual_move_bytes",
            snapshot.and_then(|s| s.allocator_actual_move_bytes),
        ),
        (
            "consumer_retained_bytes",
            snapshot.and_then(|s| s.consumer_retained_bytes),
        ),
    ] {
        match value {
            Some(value) => {
                let _ = write!(fields, "|{name}={value}");
            }
            None => {
                let _ = write!(fields, "|{name}=unavailable");
            }
        }
    }
    emit(context, "SOCKS_MEMORY", &fields);
}

fn h1_resource_fields(prefix: &str, snapshot: Option<VlessXhttpH1ResourceSnapshot>) -> String {
    snapshot.map_or_else(
        || format!("{prefix}live_pools=unavailable|{prefix}live_connections=unavailable|{prefix}connecting=unavailable|{prefix}live_requests=unavailable|{prefix}queued_waiters=unavailable"),
        |s| format!("{prefix}live_pools={}|{prefix}live_connections={}|{prefix}connecting={}|{prefix}live_requests={}|{prefix}queued_waiters={}", s.live_pools, s.live_connections, s.connecting, s.live_requests, s.queued_waiters),
    )
}

#[derive(Default)]
pub struct SessionRecords {
    ids: BTreeSet<usize>,
    protocol_ids: BTreeSet<String>,
    good: usize,
    cancelled: usize,
    errors: usize,
    close_errors: usize,
    missing_packet: usize,
    missing_identity: usize,
    max_session_uplink_buffered: usize,
    max_session_downlink_buffered: usize,
    payload_progress_missing: usize,
    payload_submitted: usize,
    payload_acknowledged: usize,
    payload_uncertain: usize,
    packets: VlessXhttpH1AsyncPacketCounters,
}

fn optional_us(value: Option<Duration>) -> String {
    value.map_or_else(
        || "unavailable".to_owned(),
        |duration| duration.as_micros().to_string(),
    )
}

fn packet_fields(packet: Option<VlessXhttpH1AsyncPacketCounters>) -> String {
    packet.map_or_else(
        || "packet_attempts=unavailable|packet_retries=unavailable|packet_exact_acked=unavailable|packet_unconfirmed_deliveries=unavailable|packet_failed_operations=unavailable|packet_active_operations=unavailable".to_owned(),
        |packet| format!("packet_attempts={}|packet_retries={}|packet_exact_acked={}|packet_unconfirmed_deliveries={}|packet_failed_operations={}|packet_active_operations={}", packet.attempts, packet.retries, packet.exact_acked, packet.unconfirmed_deliveries, packet.failed_operations, packet.active_operations),
    )
}

fn progress_fields(progress: Option<VlessPayloadProgress>) -> String {
    progress.map_or_else(
        || "payload_progress_present=false|payload_submitted_bytes=unavailable|payload_acknowledged_bytes=unavailable|payload_uncertain_bytes=unavailable|payload_submitted_semantics=successful_Write_accepted_application_bytes|first_upload_submitted_time_semantics=actual_wire_try_commit".to_owned(),
        |progress| format!("payload_progress_present=true|payload_submitted_bytes={}|payload_acknowledged_bytes={}|payload_uncertain_bytes={}|payload_submitted_semantics=successful_Write_accepted_application_bytes|first_upload_submitted_time_semantics=actual_wire_try_commit", progress.submitted(), progress.acknowledged(), progress.uncertain()),
    )
}

fn write_failure_fields(direction: &str, error: Option<VlessPayloadWriteFailure>) -> String {
    error.map_or_else(
        || format!("{direction}_write_failure=none|{direction}_write_failure_offered=not_applicable|{direction}_write_failure_unsubmitted=not_applicable|{direction}_write_failure_disposition=not_applicable"),
        |error| format!("{direction}_write_failure={:?}|{direction}_write_failure_offered={}|{direction}_write_failure_unsubmitted={}|{direction}_write_failure_disposition={:?}", error.kind(), error.offered(), error.unsubmitted(), error.disposition()),
    )
}

impl SessionRecords {
    pub fn memory_counts(&self) -> (usize, usize) {
        (self.ids.len(), self.good)
    }
    pub fn memory_retention_fields(&self) -> String {
        let string_len: usize = self.protocol_ids.iter().map(String::len).sum();
        let string_capacity: usize = self.protocol_ids.iter().map(String::capacity).sum();
        format!(
            "bench_record_ids_retained={}|bench_protocol_ids_retained={}|bench_protocol_string_len_bytes={string_len}|bench_protocol_string_capacity_bytes={string_capacity}|bench_btree_node_storage_bytes=unavailable|bench_storage_scope=exact_once_identity_validation_not_product_queue",
            self.ids.len(),
            self.protocol_ids.len(),
        )
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Validate and emit one complete fixed-field product session record without splitting its identity"
    )]
    pub fn observe(
        &mut self,
        context: &Context,
        record: &CoreNativeSocksSessionRecord,
    ) -> io::Result<()> {
        let mut first_error = None;
        if record.id == 0 || !self.ids.insert(record.id) {
            first_error = Some(failure("duplicate/invalid native frontend session id"));
        }
        let report = &record.report;
        let identity = report.protocol_session_id.as_deref();
        if let Some(identity) = identity {
            if !self.protocol_ids.insert(identity.to_owned()) {
                first_error
                    .get_or_insert_with(|| failure("duplicate native protocol session identity"));
            }
        } else {
            self.missing_identity += 1;
        }
        self.cancelled += usize::from(matches!(
            report.result,
            Ok(AsyncSocksSessionTermination::Cancelled)
        ));
        self.errors += usize::from(report.result.is_err());
        self.close_errors += usize::from(report.close_error.is_some());
        if let Some(progress) = report.payload_progress {
            self.payload_submitted += progress.submitted();
            self.payload_acknowledged += progress.acknowledged();
            self.payload_uncertain += progress.uncertain();
        } else {
            self.payload_progress_missing += 1;
        }
        self.max_session_uplink_buffered = self
            .max_session_uplink_buffered
            .max(report.counters.uplink.buffered_bytes_peak);
        self.max_session_downlink_buffered = self
            .max_session_downlink_buffered
            .max(report.counters.downlink.buffered_bytes_peak);
        let packet_clean = report.packet.is_some_and(|packet| {
            packet.attempts > 0
                && packet.exact_acked > 0
                && packet.unconfirmed_deliveries == 0
                && packet.failed_operations == 0
                && packet.active_operations == 0
        });
        let clean = first_error.is_none()
            && matches!(
                report.result,
                Ok(AsyncSocksSessionTermination::PacketClosed {
                    direction: SocksRelayDirection::Downlink
                })
            )
            && report.connect_reply == Some(SocksReplyCode::Succeeded)
            && report.close_error.is_none()
            && packet_clean
            && identity.is_some()
            && !report.protocol_session_id_omitted
            && report.payload_progress.is_some_and(|progress| {
                progress.submitted() == context.config.payload_bytes
                    && progress.acknowledged() == context.config.payload_bytes
                    && progress.uncertain() == 0
            })
            && report.counters.uplink.first_write_failure.is_none()
            && report.counters.downlink.first_write_failure.is_none()
            && report.counters.uplink.read_bytes == context.config.payload_bytes as u64
            && report.counters.uplink.committed_bytes == context.config.payload_bytes as u64
            && report.counters.downlink.read_bytes
                == (context.config.download_bytes + TARGET_READY.len()) as u64
            && report.counters.downlink.committed_bytes
                == (context.config.download_bytes + TARGET_READY.len()) as u64;
        self.good += usize::from(clean);
        if let Some(packet) = report.packet {
            self.packets.attempts += packet.attempts;
            self.packets.retries += packet.retries;
            self.packets.exact_acked += packet.exact_acked;
            self.packets.unconfirmed_deliveries += packet.unconfirmed_deliveries;
            self.packets.failed_operations += packet.failed_operations;
            self.packets.active_operations += packet.active_operations;
        } else {
            self.missing_packet += 1;
        }
        let t = report.timings;
        emit(
            context,
            "SOCKS_SESSION",
            &format!(
                "entry=corehost_socks|client_session_id={}|socks_peer_addr={}|protocol_session_id={}|protocol_session_id_omitted={}|admitted_us={}|timing_origin=core_admission|clean={clean}|termination={}|connect_reply={}|close_error={}|method_reply_us={}|password_reply_us=not_applicable|handshake_finished_us={}|upload_ready_us={}|connect_reply_us={}|first_upload_submitted_us={}|first_upload_us={}|first_upload_exact_acked_us={}|first_download_us={}|downlink_eof_us={}|cancellation_observed_us={}|relay_finished_us={}|close_finished_us={}|close_duration_us={}|session_finished_us={}|handshake_read_bytes={}|handshake_write_bytes={}|handshake_partial_reads={}|handshake_partial_writes={}|connect_reply_bytes={}|connect_reply_partial_writes={}|pipeline_bytes={}|pipeline_committed={}|uplink_buffered_bytes_peak={}|downlink_buffered_bytes_peak={}|uplink_read_bytes={}|uplink_committed_bytes={}|uplink_reads={}|uplink_writes={}|uplink_partial_reads={}|uplink_partial_writes={}|downlink_read_bytes={}|downlink_committed_bytes={}|downlink_reads={}|downlink_writes={}|downlink_partial_reads={}|downlink_partial_writes={}|{}",
                record.id,
                record.peer_addr,
                common::field(identity.unwrap_or("unavailable")),
                report.protocol_session_id_omitted,
                record
                    .admitted_at
                    .saturating_duration_since(context.config.epoch)
                    .as_micros(),
                common::field(&format!("{:?}", report.result)),
                common::field(&format!("{:?}", report.connect_reply)),
                common::field(&format!("{:?}", report.close_error)),
                optional_us(t.method_reply),
                optional_us(t.handshake_finished),
                optional_us(t.upload_ready),
                optional_us(t.connect_reply),
                optional_us(t.first_upload_submitted),
                optional_us(t.first_upload),
                optional_us(t.first_upload_exact_acked),
                optional_us(t.first_download),
                optional_us(t.downlink_eof),
                optional_us(t.cancellation_observed),
                optional_us(t.relay_finished),
                optional_us(t.close_finished),
                optional_us(t.close_duration),
                t.session_finished.as_micros(),
                report.counters.handshake_read_bytes,
                report.counters.handshake_write_bytes,
                report.counters.handshake_partial_reads,
                report.counters.handshake_partial_writes,
                report.counters.connect_reply_bytes,
                report.counters.connect_reply_partial_writes,
                report.counters.pipeline_bytes,
                report.counters.pipeline_committed,
                report.counters.uplink.buffered_bytes_peak,
                report.counters.downlink.buffered_bytes_peak,
                report.counters.uplink.read_bytes,
                report.counters.uplink.committed_bytes,
                report.counters.uplink.reads,
                report.counters.uplink.writes,
                report.counters.uplink.partial_reads,
                report.counters.uplink.partial_writes,
                report.counters.downlink.read_bytes,
                report.counters.downlink.committed_bytes,
                report.counters.downlink.reads,
                report.counters.downlink.writes,
                report.counters.downlink.partial_reads,
                report.counters.downlink.partial_writes,
                [packet_fields(report.packet), progress_fields(report.payload_progress), write_failure_fields("uplink", report.counters.uplink.first_write_failure), write_failure_fields("downlink", report.counters.downlink.first_write_failure), format!("uplink_socket_pending_reads={}|uplink_socket_pending_writes={}|downlink_socket_pending_reads={}|downlink_socket_pending_writes={}", report.counters.uplink.pending_reads, report.counters.uplink.pending_writes, report.counters.downlink.pending_reads, report.counters.downlink.pending_writes)].join("|"),
            ),
        );
        first_error.map_or(Ok(()), Err)
    }
}

fn snapshot_fields(s: &CoreNativeSocksSnapshot) -> String {
    format!(
        "native_listener_alive={}|native_owner_alive={}|native_active_capacity={}|native_handshake_capacity={}|native_reserved_active={}|native_reserved_handshakes={}|native_active_permits_peak={}|native_handshake_permits_peak={}|native_accepted={}|native_active={}|native_active_peak={}|native_handshakes={}|native_handshake_peak={}|native_sockets={}|native_tasks_started={}|native_tasks_finished={}|native_tasks_joined={}|native_frontend_tasks={}|native_frontend_task_peak={}|native_session_future_bytes={}|native_session_future_bytes_peak={}|native_task_panics={}|native_tasks_aborted={}|native_accept_failures={}|native_owner_panics={}|native_records_dropped={}|native_reports_completed={}|native_blocked={}|native_address_rejected={}|native_cancelled={}|native_packet_closed={}|native_downlink_eofs={}|native_session_errors={}|native_close_errors={}|native_auth_workers={}|native_auth_queue_capacity={}|native_auth_queued={}|native_auth_queue_peak={}|native_auth_active={}|native_auth_active_peak={}|native_auth_submitted={}|native_auth_finished={}|native_auth_skipped={}|native_auth_dropped_replies={}|native_auth_panics={}|live_driver_workers={}|live_driver_sessions={}|live_driver_admissions={}|live_driver_endpoints={}|live_driver_tasks={}|live_driver_task_peak={}|live_timer_subscriptions={}|live_timer_peak={}|live_timer_helper_alive={}|native_relay_socket_reads_pending={}|native_relay_socket_writes_pending={}|native_relay_socket_reads_pending_peak={}|native_relay_socket_writes_pending_peak={}",
        s.listener_alive,
        s.owner_alive,
        s.active_capacity,
        s.handshake_capacity,
        s.reserved_active,
        s.reserved_handshakes,
        s.active_permits_peak,
        s.handshake_permits_peak,
        s.accepted,
        s.active,
        s.active_peak,
        s.handshakes,
        s.handshake_peak,
        s.sockets,
        s.tasks_started,
        s.tasks_finished,
        s.tasks_joined,
        s.frontend_tasks,
        s.frontend_task_peak,
        s.session_future_bytes,
        s.session_future_bytes_peak,
        s.task_panics,
        s.tasks_aborted,
        s.accept_failures,
        s.owner_panics,
        s.records_dropped,
        s.reports_completed,
        s.blocked,
        s.address_rejected,
        s.cancelled,
        s.packet_closed,
        s.downlink_eofs,
        s.session_errors,
        s.close_errors,
        s.auth.worker_alive,
        s.auth.queue_capacity,
        s.auth.queued,
        s.auth.queue_peak,
        s.auth.active,
        s.auth.active_peak,
        s.auth.submitted,
        s.auth.finished,
        s.auth.skipped,
        s.auth.dropped_replies,
        s.auth.panics,
        s.driver.worker_threads,
        s.driver.sessions,
        s.driver.admissions,
        s.driver.endpoints,
        s.driver.tasks,
        s.driver.task_peak,
        s.driver.timer_subscriptions,
        s.driver.timer_peak,
        s.driver.timer_helper_alive,
        s.relay_socket_reads_pending,
        s.relay_socket_writes_pending,
        s.relay_socket_reads_pending_peak,
        s.relay_socket_writes_pending_peak,
    )
}

pub fn emit_snapshot(context: &Context, stage: &str, snapshot: &CoreNativeSocksSnapshot) {
    emit(
        context,
        "SOCKS_SNAPSHOT",
        &format!(
            "entry=corehost_socks|stage={stage}|{}",
            snapshot_fields(snapshot)
        ),
    );
}

#[allow(
    clippy::too_many_lines,
    reason = "One complete bounded native report schema and its explicit qualification predicates"
)]
fn native_fields(
    report: &CoreNativeSocksReport,
    records: &SessionRecords,
    platform: &PlatformNetwork,
    expected: usize,
    payload_bytes: usize,
) -> (bool, String) {
    let (platform_clean, protocol) =
        super::native_metrics::describe(platform, &report.endpoint_counters);
    let c = report.endpoint_counters;
    let mut clean = report.clean
        && report.resource_cleanup_clean
        && platform_clean
        && report.snapshot.accepted == expected
        && report.snapshot.reports_completed == expected
        && report.snapshot.records_dropped == 0
        && report.snapshot.session_errors == 0
        && report.snapshot.close_errors == 0
        && report.snapshot.cancelled == 0
        && report.snapshot.blocked == 0
        && report.snapshot.address_rejected == 0
        && records.good == expected
        && records.ids.len() == expected
        && records.missing_packet == 0
        && records.missing_identity == 0
        && records.payload_progress_missing == 0
        && records.payload_submitted == expected * payload_bytes
        && records.payload_acknowledged == records.payload_submitted
        && records.payload_uncertain == 0
        && records.packets.attempts == c.packet_attempts
        && records.packets.retries == c.packet_retries
        && records.packets.exact_acked == c.packet_exact_acked
        && records.packets.unconfirmed_deliveries == c.packet_unconfirmed
        && records.packets.failed_operations == c.packet_failures
        && records.packets.active_operations == c.packet_active;
    let mut fields = format!(
        "{}|{}|native_resource_cleanup_clean={}|native_exit_error={}|native_driver_shutdown_error={}|native_frontend_drain_timed_out={}|native_endpoint_drain_timed_out={}|native_shutdown_us={}|native_records_observed={}|native_records_good={}|native_records_cancelled={}|native_records_errors={}|native_records_close_errors={}|native_records_missing_packet={}|native_records_missing_identity={}|native_max_session_uplink_buffered_bytes={}|native_max_session_downlink_buffered_bytes={}|native_relay_buffer_capacity_per_direction=16384|native_session_future_bytes_scope=boxed_frontend_future_excludes_protocol_and_handshake_heap",
        snapshot_fields(&report.snapshot),
        protocol,
        report.resource_cleanup_clean,
        common::field(&format!("{:?}", report.exit_error)),
        common::field(&format!("{:?}", report.driver_shutdown_error)),
        report.frontend_drain.timed_out(),
        report.endpoint_drain.timed_out(),
        report.shutdown_duration.as_micros(),
        records.ids.len(),
        records.good,
        records.cancelled,
        records.errors,
        records.close_errors,
        records.missing_packet,
        records.missing_identity,
        records.max_session_uplink_buffered,
        records.max_session_downlink_buffered,
    );
    let _ = write!(
        fields,
        "|native_payload_progress_missing={}|native_payload_submitted_bytes={}|native_payload_acknowledged_bytes={}|native_payload_uncertain_bytes={}|native_payload_progress_scope=actual_writer_progress_after_close",
        records.payload_progress_missing,
        records.payload_submitted,
        records.payload_acknowledged,
        records.payload_uncertain
    );
    if let Some(endpoint) = report.endpoint {
        clean &= endpoint.sessions_remaining == 0
            && endpoint.connections_remaining == 0
            && endpoint.requests_remaining == 0
            && endpoint.close_errors == 0
            && endpoint.sessions_aborted == 0
            && endpoint.pool_shutdown_overruns == 0
            && endpoint.parent_pools_observed == endpoint.parent_pools_closed
            && endpoint.packet_ack_capability == VlessXhttpPacketAckCapability::Supported;
        let _ = write!(
            fields,
            "|packet_ack={:?}|client_sessions_remaining={}|client_live_connections={}|client_live_requests={}|client_close_errors={}|client_sessions_aborted={}|client_pool_shutdown_overruns={}|parent_pools_observed={}|parent_pools_closed={}|client_endpoint_shutdown_us={}",
            endpoint.packet_ack_capability,
            endpoint.sessions_remaining,
            endpoint.connections_remaining,
            endpoint.requests_remaining,
            endpoint.close_errors,
            endpoint.sessions_aborted,
            endpoint.pool_shutdown_overruns,
            endpoint.parent_pools_observed,
            endpoint.parent_pools_closed,
            endpoint.duration.as_micros()
        );
    } else {
        clean = false;
        fields.push_str("|packet_ack=unavailable|client_endpoint_report=unavailable");
    }
    if let Some(driver) = report.driver {
        let _ = write!(
            fields,
            "|{}",
            super::native_metrics::driver_fields(driver, 2, report.snapshot.driver)
        );
    } else {
        clean = false;
        fields.push_str("|client_driver_report=unavailable");
    }
    if let Some(auth) = report.auth {
        let _ = write!(
            fields,
            "|native_auth_join_us={}|native_auth_join_panicked={}",
            auth.join_duration.as_micros(),
            auth.join_panicked
        );
    } else {
        fields.push_str(
            "|native_auth_join_us=not_applicable|native_auth_join_panicked=not_applicable",
        );
    }
    (clean, fields)
}

fn sync_fields(
    context: &Context,
    report: &CoreRunReport,
    platform: &PlatformNetwork,
    expected: usize,
) -> (bool, usize, usize, String) {
    let mut clean = report.listeners().len() == 1 && report.vless_h1_endpoints().len() == 1;
    let mut success = 0;
    let mut failed = 0;
    let mut fields = "packet_metrics_scope=not_applicable|packet_attempts=not_applicable|packet_retries=not_applicable|packet_exact_acked=not_applicable|packet_unconfirmed_deliveries=not_applicable|packet_failed_operations=not_applicable|packet_active_operations=not_applicable|sync_session_internal_metrics=unavailable".to_owned();
    for listener in report.listeners() {
        let run = listener.report();
        let s = run.report();
        success += s.completed();
        failed += s.failed() + s.panicked() + s.blocked();
        clean &= s.accepted() == expected
            && s.completed() == expected
            && s.failed() == 0
            && s.panicked() == 0
            && s.blocked() == 0
            && s.cancelled() == 0
            && s.pending() == 0
            && s.active() == 0
            && s.accept_closed_races() == 0
            && !run.shutdown_bound_exceeded();
        let _ = write!(
            fields,
            "|sync_accepted={}|sync_handshakes_started={}|sync_completed={}|sync_failed={}|sync_panicked={}|sync_blocked={}|sync_cancelled={}|sync_pending={}|sync_active={}|sync_peak_pending={}|sync_peak_active={}|sync_backpressure_events={}|sync_accept_closed_races={}|sync_shutdown_bound_exceeded={}|sync_listener_termination={:?}",
            s.accepted(),
            s.handshakes_started(),
            s.completed(),
            s.failed(),
            s.panicked(),
            s.blocked(),
            s.cancelled(),
            s.pending(),
            s.active(),
            s.peak_pending(),
            s.peak_active(),
            s.backpressure_events(),
            s.accept_closed_races(),
            run.shutdown_bound_exceeded(),
            run.termination()
        );
        if s.failed() != 0 {
            let _ = write!(
                fields,
                "|sync_first_failure_category={:?}|sync_first_failure_session_error={}",
                s.first_failure(),
                super::common::field(&format!("{:?}", s.first_failure_session_error())),
            );
            if let Some(source) = s.first_failure_relay_io() {
                let _ = write!(
                    fields,
                    "|sync_first_failure_source_clock=client_process_epoch|sync_first_failure_source_us={:?}|sync_first_failure_source_stage={:?}|sync_first_failure_source_direction={:?}|sync_first_failure_source_operation={:?}|sync_first_failure_source_kind={:?}|sync_first_failure_source_raw_os={:?}|sync_first_failure_source_peer={:?}|sync_first_failure_source_local={:?}|sync_first_failure_source_caller_cancelled={}|sync_first_failure_source_relay_aborted={}|sync_first_failure_source_packet_stop={}|sync_first_failure_source_packet_write_closing={}",
                    source
                        .observed_at
                        .checked_duration_since(context.config.epoch)
                        .map(|value| value.as_micros()),
                    source.stage,
                    source.direction,
                    source.operation,
                    source.kind,
                    source.raw_os_error,
                    source.socks_peer,
                    source.socks_local,
                    source.caller_cancelled,
                    source.relay_aborted,
                    source.packet_stop,
                    source.packet_write_closing,
                );
            } else {
                fields.push_str("|sync_first_failure_source=unavailable");
            }
        }
    }
    for endpoint in report.vless_h1_endpoints() {
        let e = endpoint.report();
        clean &= e.live_connections() == 0
            && e.live_requests() == 0
            && e.sessions_aborted() == 0
            && e.pool_shutdown_overruns() == 0
            && e.parent_pools_observed() == e.parent_pools_closed()
            && e.packet_ack_capability() == VlessXhttpPacketAckCapability::Supported;
        let _ = write!(
            fields,
            "|packet_ack={:?}|client_live_connections={}|client_live_requests={}|client_sessions_aborted={}|client_pool_shutdown_overruns={}|parent_pools_observed={}|parent_pools_closed={}|client_endpoint_shutdown_us=unavailable",
            e.packet_ack_capability(),
            e.live_connections(),
            e.live_requests(),
            e.sessions_aborted(),
            e.pool_shutdown_overruns(),
            e.parent_pools_observed(),
            e.parent_pools_closed()
        );
    }
    let classified = common::platform_clean(
        platform.report(),
        platform.experimental_ack_begin_cancellations(),
        platform.experimental_ack_connect_cancellations(),
    );
    clean &= classified;
    let _ = write!(fields, "|platform_classified_clean={classified}");
    (clean, success, failed, fields)
}

fn resource_clean(report: &CoreRunReport) -> bool {
    if let Some(native) = report.native_socks() {
        return native.resource_cleanup_clean;
    }
    report.listeners().iter().all(|listener| {
        listener.report().report().active() == 0
            && listener.report().report().pending() == 0
            && !listener.report().shutdown_bound_exceeded()
    }) && report.vless_h1_endpoints().iter().all(|endpoint| {
        endpoint.report().live_connections() == 0
            && endpoint.report().live_requests() == 0
            && endpoint.report().pool_shutdown_overruns() == 0
    })
}

pub fn summarize_core(
    context: &Context,
    report: &CoreRunReport,
    records: &SessionRecords,
    platform: &PlatformNetwork,
    resolver_calls: usize,
    prepare_start_us: u128,
    shutdown_wall: Duration,
) -> RoundSummary {
    let expected = context.config.sessions();
    let (business_clean, success, failed, fields) = report.native_socks().map_or_else(
        || sync_fields(context, report, platform, expected),
        |native| {
            let (clean, fields) = native_fields(
                native,
                records,
                platform,
                expected,
                context.config.payload_bytes,
            );
            (
                clean,
                records.good,
                records.errors + records.close_errors,
                fields,
            )
        },
    );
    let dispatcher = report.dispatcher();
    let clean = report.is_clean()
        && business_clean
        && resolver_calls == 0
        && dispatcher.dispatched() == expected
        && dispatcher.established() == expected
        && dispatcher.blocked() == 0
        && dispatcher.failed() == 0;
    RoundSummary {
        clean,
        success,
        failure: failed,
        extra: format!(
            "entry=corehost_socks|actual_mode={:?}|core_is_clean={}|core_resource_cleanup_clean={}|core_start_failed={}|core_runtime_failed={}|core_cleanup_failures={}|core_cleanup_failures_truncated={}|core_shutdown_bound_exceeded={}|core_terminal_state={:?}|core_shutdown_us={}|shutdown_us={}|prepare_start_us={prepare_start_us}|resolver_calls={resolver_calls}|dispatcher_dispatched={}|dispatcher_established={}|dispatcher_blocked={}|dispatcher_failed={}|parent_logical_limit={}|xmux_parent_cap={}|business_incomplete={}|{}|{}",
            report.socks_execution_mode(),
            report.is_clean(),
            resource_clean(report),
            report.start_failure().is_some(),
            report.runtime_failure().is_some(),
            report.cleanup_failures().len(),
            report.cleanup_failures_truncated(),
            report.shutdown_bound_exceeded(),
            report.terminal_state(),
            report.shutdown_duration().as_micros(),
            shutdown_wall.as_micros(),
            dispatcher.dispatched(),
            dispatcher.established(),
            dispatcher.blocked(),
            dispatcher.failed(),
            context.config.profile.parent_logical_limit(),
            context.config.parent_cap(),
            expected.saturating_sub(success),
            common::platform_fields(platform),
            fields,
        ),
    }
}
