// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Reuses the prior direct-client role/phase accounting formulas. Raw failure
//! counts stay intact; only actually matched ACK-owner cancellations are classified.
use std::fmt::Write as _;

use weneed_runtime::{
    NativeH1ConnectRole, NativeH1ConnectSnapshot, PlatformNetwork, VlessXhttpH1AsyncCounters,
    VlessXhttpH1AsyncDriverReport, VlessXhttpH1AsyncDriverSnapshot,
};

struct PlatformFacts {
    native: NativeH1ConnectSnapshot,
    raw_begin_cancelled: usize,
    raw_finish_cancelled: usize,
    role_cancel_delta: Option<u64>,
    clean: bool,
}

fn native_roles_clean(
    snapshot: &NativeH1ConnectSnapshot,
    counters: &VlessXhttpH1AsyncCounters,
) -> bool {
    snapshot.roles.iter().enumerate().all(|(index, role)| {
        let cancelled = role.precheck.cancelled
            + role.begin.cancelled
            + role.finish_tokio.cancelled
            + role.finish_tokio.dropped;
        let errors = role.precheck.errors + role.begin.errors + role.finish_tokio.errors;
        let common = role.active == 0
            && role.started == role.terminal_count()
            && u64::try_from(role.started).ok() == Some(counters.role_connects[index])
            && role.precheck.dropped == 0
            && role.begin.dropped == 0
            && errors == 0;
        if index == NativeH1ConnectRole::Ack.index() {
            common
                && u64::try_from(cancelled).ok() == Some(counters.role_connect_cancellations[index])
                && counters.role_connect_errors[index] == counters.role_connect_cancellations[index]
        } else {
            common
                && cancelled == 0
                && role.completed == role.started
                && counters.role_connect_errors[index] == 0
                && counters.role_connect_cancellations[index] == 0
        }
    })
}

fn platform_facts(
    platform: &PlatformNetwork,
    counters: &VlessXhttpH1AsyncCounters,
) -> PlatformFacts {
    let report = platform.report();
    let native = platform.experimental_native_h1_connect_snapshot();
    let ack = native.roles[NativeH1ConnectRole::Ack.index()];
    let mut begin = 0;
    let mut finish = 0;
    let mut categories_valid = true;
    for (origin, category, count) in platform.experimental_failure_snapshot() {
        match (origin, category) {
            ("begin", "cancelled") => begin += count,
            ("finish_tokio", "cancelled") => finish += count,
            _ => categories_valid = false,
        }
    }
    let physical_cancelled = u64::try_from(begin + finish).ok();
    let role_cancel_delta = physical_cancelled
        .and_then(|count| counters.role_connect_cancellations[2].checked_sub(count));
    let clean = categories_valid
        && report.sockets_created() > 0
        && report.sockets_created() == report.policy_calls()
        && report.sockets_created() == report.connects_started() + begin
        && report.connects_started() == report.connects_completed() + finish
        && report.failures() == begin + finish
        && begin == ack.begin.cancelled
        && finish == ack.finish_tokio.cancelled + ack.finish_tokio.dropped
        && role_cancel_delta == u64::try_from(ack.precheck.cancelled).ok()
        && native_roles_clean(&native, counters)
        && native.trace_dropped == 0;
    PlatformFacts {
        native,
        raw_begin_cancelled: begin,
        raw_finish_cancelled: finish,
        role_cancel_delta,
        clean,
    }
}

fn platform_owner_fields(facts: &PlatformFacts) -> String {
    let mut fields = format!(
        "native_platform_clean={}|native_platform_raw_begin_cancelled={}|native_platform_raw_finish_tokio_cancelled={}|native_ack_cancel_role_minus_platform={}|native_platform_trace_capacity={}|native_platform_trace_events={}|native_platform_trace_dropped={}",
        facts.clean,
        facts.raw_begin_cancelled,
        facts.raw_finish_cancelled,
        facts
            .role_cancel_delta
            .map_or_else(|| "unavailable".to_owned(), |value| value.to_string()),
        facts.native.trace_capacity,
        facts.native.trace_events,
        facts.native.trace_dropped,
    );
    for (index, role) in ["packet", "downlink", "ack", "resume", "close"]
        .into_iter()
        .enumerate()
    {
        let counters = facts.native.roles[index];
        let _ = write!(
            fields,
            "|native_platform_{role}_started={}|native_platform_{role}_active={}|native_platform_{role}_completed={}|native_platform_{role}_terminal={}",
            counters.started,
            counters.active,
            counters.completed,
            counters.terminal_count(),
        );
        for (stage, counts) in [
            ("precheck", counters.precheck),
            ("begin", counters.begin),
            ("finish_tokio", counters.finish_tokio),
        ] {
            let _ = write!(
                fields,
                "|native_platform_{role}_{stage}_cancelled={}|native_platform_{role}_{stage}_errors={}|native_platform_{role}_{stage}_dropped={}",
                counts.cancelled, counts.errors, counts.dropped,
            );
        }
    }
    fields
}

fn counter_fields(counters: &VlessXhttpH1AsyncCounters) -> String {
    let mut fields = format!(
        "packet_metrics_scope=core_native_endpoint_sessions|packet_attempts={}|packet_retries={}|packet_exact_acked={}|packet_unconfirmed_deliveries={}|packet_failed_operations={}|packet_active_operations={}",
        counters.packet_attempts,
        counters.packet_retries,
        counters.packet_exact_acked,
        counters.packet_unconfirmed,
        counters.packet_failures,
        counters.packet_active,
    );
    for (index, role) in ["packet", "downlink", "ack", "resume", "close"]
        .into_iter()
        .enumerate()
    {
        let _ = write!(
            fields,
            "|native_{role}_connects={}|native_{role}_connect_errors={}|native_{role}_connect_cancellations={}|native_{role}_requests={}|native_{role}_responses={}",
            counters.role_connects[index],
            counters.role_connect_errors[index],
            counters.role_connect_cancellations[index],
            counters.role_requests[index],
            counters.role_responses[index],
        );
    }
    let _ = write!(
        fields,
        "|ack_checks={}|ack_timer_checks={}|ack_progress_checks={}|ack_decisions={}|ack_completions={}|ack_http_failures={}|ack_stopped={}|ack_trace_dropped={}",
        counters.ack_checks,
        counters.ack_timer_checks,
        counters.ack_progress_checks,
        counters.ack_decisions,
        counters.ack_completions,
        counters.ack_http_failures,
        counters.ack_stopped,
        counters.trace_dropped,
    );
    let _ = write!(
        fields,
        "|native_h1_preflight_failures={}|native_h1_committed_ambiguities={}|native_h1_cancellations={}|native_h1_deadlines={}|native_h1_stream_lifetime_expiries={}|native_h1_framing_failures={}|native_h1_early_closes={}|native_h1_deadline_policy=only_explicit_stream_lifetime_retirement",
        counters.h1_preflight_failures,
        counters.h1_committed_ambiguities,
        counters.h1_cancellations,
        counters.h1_deadlines,
        counters.h1_stream_lifetime_expiries,
        counters.h1_framing_failures,
        counters.h1_early_closes,
    );
    fields
}

pub fn driver_fields(
    report: VlessXhttpH1AsyncDriverReport,
    configured_workers: usize,
    snapshot: VlessXhttpH1AsyncDriverSnapshot,
) -> String {
    format!(
        "client_driver_worker_threads_configured={configured_workers}|client_driver_worker_threads_terminal={}|client_driver_session_capacity={}|client_driver_sessions_remaining={}|client_driver_tasks_remaining={}|client_driver_task_peak={}|client_driver_tasks_started={}|client_driver_tasks_finished={}|client_driver_cleanup_panics={}|client_driver_cleanup_failures={}|client_driver_shutdown_us={}|client_driver_external_shutdown_helper={}|client_timer_subscriptions_remaining={}|client_timer_peak={}|client_timer_registered={}|client_timer_completed={}|client_timer_cancelled={}|client_timer_helper_alive={}|client_timer_join_us={}|client_driver_admission_capacity={}|client_driver_admissions_remaining={}|client_driver_endpoint_capacity={}|client_driver_endpoints_remaining={}|client_driver_snapshot_scope=after_core_endpoint_drop|client_driver_endpoints_at_driver_join={}",
        snapshot.worker_threads,
        snapshot.session_capacity,
        snapshot.sessions,
        snapshot.tasks,
        snapshot.task_peak,
        snapshot.tasks_started,
        snapshot.tasks_finished,
        snapshot.cleanup_panics,
        snapshot.cleanup_failures,
        report.duration.as_micros(),
        report.external_shutdown_helper,
        snapshot.timer_subscriptions,
        snapshot.timer_peak,
        snapshot.timer_registered,
        snapshot.timer_completed,
        snapshot.timer_cancelled,
        snapshot.timer_helper_alive,
        report.timer_join_duration.as_micros(),
        snapshot.admission_capacity,
        snapshot.admissions,
        snapshot.endpoint_capacity,
        snapshot.endpoints,
        report.snapshot.endpoints,
    )
}

pub fn describe(
    platform: &PlatformNetwork,
    counters: &VlessXhttpH1AsyncCounters,
) -> (bool, String) {
    let facts = platform_facts(platform, counters);
    let clean = facts.clean
        && counters.packet_unconfirmed == 0
        && counters.packet_failures == 0
        && counters.packet_active == 0
        && counters.h1_committed_ambiguities == 0
        && counters.h1_deadlines == counters.h1_stream_lifetime_expiries
        && counters.h1_framing_failures == 0
        && counters.h1_early_closes == 0;
    (
        clean,
        format!(
            "{}|{}",
            counter_fields(counters),
            platform_owner_fields(&facts)
        ),
    )
}
