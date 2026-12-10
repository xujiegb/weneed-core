// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#![allow(
    clippy::too_many_lines,
    clippy::too_many_arguments,
    clippy::type_complexity,
    reason = "Finite integration fixture keeps original peer/task ownership and failure cleanup visible together"
)]
//! Native shared-cohort fixture. The registered entry assembles real peers,
//! fixed pressure lanes, normal Core traffic and the final original joins.
use super::*;
#[path = "h2_shared_pressure.rs"]
mod pressure;
use crate::vless_xhttp_client::h2_asynchronous::SharedPressureTask;
use pressure::{FlowEvent, RealityPressureReport, SharedCoordinate};
#[path = "h2_shared_fixture.rs"]
mod fixture_driver;

#[test]
#[ignore = "C100/C1000 Native shared Reality/MLDSA/H2-window groups1..3; explicit source-bound release run"]
fn real_h2_native_shared_registered_group() -> io::Result<()> {
    fixture_driver::registered_group(SharedCoordinate::environment()?)
}

pub(crate) struct SharedPressureSet {
    // First four lanes are network-Pending probes, next four are real verifier
    // CPU probes. All eight retain original authenticated Reality transport.
    pub(crate) reality: Vec<SharedPressureTask<RealityPressureReport>>,
    pub(crate) flow: Vec<SharedPressureTask<RealityPressureReport>>,
    pub(crate) finished: Option<Box<dyn FnOnce(bool)>>,
}

#[allow(
    clippy::too_many_arguments,
    reason = "Reuse the existing exact Core/cohort fixture owners"
)]
pub(crate) fn execute_shared_native_cohort<S>(
    fixture: &Fixture,
    json: &str,
    reservation: StdListener,
    runtime: &tokio::runtime::Runtime,
    target: Arc<TcpListener>,
    coordinate: SharedCoordinate,
    origin: Instant,
    deadline: Instant,
    setup: S,
) -> io::Result<(
    H2AckQualificationSnapshot,
    Vec<RealityPressureReport>,
    Vec<RealityPressureReport>,
)>
where
    S: FnOnce(&crate::CoreControl, &H2AckQualification, Instant) -> io::Result<SharedPressureSet>,
{
    let c = coordinate.concurrency;
    require(
        [100, 1000].contains(&c) && (1..=3).contains(&coordinate.group),
        "unregistered shared coordinate",
    )?;
    let socks = reservation.local_addr()?;
    let run = H2AckQualification::new(c, 150, EVENTS)?;
    let network = fixture::core_platform(false);
    let dns = Arc::new(AtomicUsize::new(0));
    let prepared = CoreInstanceBuilder::new(
        weneed_config_adapter::parse_core_config_json(json).map_err(fail)?,
        NoDns(dns.clone()),
        FirstAddress,
        network.clone(),
        fixture::core_policy()?,
    )
    .with_vless_client(fixture::core_security()?.with_h2_ack_qualification(run.clone()))
    .with_socks_execution_mode(CoreSocksExecutionMode::NativeH2Experimental)
    .prepare()
    .map_err(fail)?;
    drop(reservation);
    let core = prepared.start().map_err(fail)?;
    let control = core.control();
    let mut pressure = setup(&control, &run, deadline);
    let data = match &pressure {
        Ok(set) if set.reality.len() == 8 && set.flow.len() == 4 => traffic(
            runtime,
            target,
            c,
            socks,
            fixture.target_address,
            &run,
            deadline,
        ),
        _ => Err(fail(
            "fixed 8 Reality + 4 H2 capacity-pressure lanes were not installed",
        )),
    };
    if data.is_err() {
        control.request_shutdown();
    }
    if let Ok(set) = &mut pressure
        && let Some(finished) = set.finished.take()
    {
        finished(data.is_ok());
    }
    let settled = if data.is_ok() {
        wait_frontends(&run, c, deadline)
    } else {
        Ok(())
    };
    let pressure_results = runtime.block_on(async {
        let set = pressure?;
        let mut reality = Vec::new();
        let mut flow = Vec::new();
        let mut errors = Vec::new();
        for task in set.reality {
            match task.join().await {
                Ok(report) => reality.push(report),
                Err(error) => errors.push(error.to_string()),
            }
        }
        for task in set.flow {
            match task.join().await {
                Ok(report) => flow.push(report),
                Err(error) => errors.push(error.to_string()),
            }
        }
        if !errors.is_empty() {
            return Err(fail(format!("pressure original joins failed: {errors:?}")));
        }
        Ok((reality, flow))
    });
    let report = core.shutdown().map_err(fail);
    let records = control.drain_native_h2_socks_sessions();
    let snapshot = run.snapshot();
    if let Ok((reality, flow)) = &pressure_results {
        fixture_driver::dump_pressure_events(coordinate, reality, flow, origin);
    }
    eprintln!(
        "H2_SHARED_COHORT_TERMINAL|c={c}|group={}|normal_socks={c}|auxiliary_driver_tasks=12|data_ok={}|pressure={pressure_results:?}|core={report:?}|records={records:?}",
        coordinate.group,
        data.is_ok()
    );
    let (clients, targets) = data?;
    settled?;
    let report = report?;
    core_clean(&report, CoreSocksExecutionMode::NativeH2Experimental, c)?;
    observations(
        &snapshot,
        c,
        CoreSocksExecutionMode::NativeH2Experimental,
        &clients,
        origin,
        coordinate.group,
    )?;
    require(
        targets.len() == c
            && records.len() == c
            && records.iter().all(|record| {
                record.report.payload_progress.is_some_and(|progress| {
                    progress.submitted() == BYTES && progress.uncertain() == 0
                }) && record.report.counters.uplink.committed_bytes == BYTES as u64
                    && record.report.counters.downlink.committed_bytes == BYTES as u64
                    && record.report.close_error.is_none()
            })
            && dns.load(Ordering::Acquire) == 0
            && network.report().failures() == 0,
        "normal/shared population mismatch",
    )?;
    let (reality, flow) = pressure_results?;
    require(
        reality.len() == 8 && flow.len() == 4,
        "missing pressure owner report",
    )?;
    audit_shared_coverage(&snapshot, &reality, &flow)?;
    // The caller additionally joins all peer workers and checks each original
    // physical connection identity before emitting the group PASS marker.
    Ok((snapshot, reality, flow))
}

fn audit_shared_coverage(
    snapshot: &H2AckQualificationSnapshot,
    reality: &[RealityPressureReport],
    flow: &[RealityPressureReport],
) -> io::Result<()> {
    use crate::reality_async::SharedRealityEvent;
    require(
        reality.len() == 8 && flow.len() == 4,
        "pressure populations differ",
    )?;
    for session in &snapshot.sessions {
        require(
            session.has_complete_periods() && session.periods.len() == 150,
            "normal session has no exact 150-period window",
        )?;
        let start = session
            .window_started
            .ok_or_else(|| fail("normal window start missing"))?;
        let end = session
            .window_finished
            .ok_or_else(|| fail("normal window end missing"))?;
        let network_overlap = reality[..4].iter().any(|report| {
            report
                .observations
                .iter()
                .enumerate()
                .any(|(index, event)| {
                    let SharedRealityEvent::HandshakeReadPending { at, .. } = event else {
                        return false;
                    };
                    let resumed =
                        report.observations[index + 1..]
                            .iter()
                            .find_map(|event| match event {
                                SharedRealityEvent::PacketCpu { began, .. } => Some(*began),
                                _ => None,
                            });
                    resumed.is_some_and(|resumed| {
                        session.periods.iter().any(|period| {
                            period.check_started >= *at && period.check_started <= resumed
                        })
                    })
                })
        });
        let cpu_overlap=reality[4..].iter().any(|report| report.observations.iter().any(|event|matches!(event,
            SharedRealityEvent::PacketCpu {began,ended,authenticated_before:false,authenticated_after:true,succeeded:true,..}
                if *began<=end && *ended>=start && *ended>=*began
        )));
        let flow_overlap = flow.iter().any(|report| {
            let mut boundaries = report
                .flow_events
                .iter()
                .enumerate()
                .filter_map(|(index, event)| {
                    matches!(event, FlowEvent::Connection { .. }).then_some(index)
                })
                .collect::<Vec<_>>();
            boundaries.push(report.flow_events.len());
            boundaries.windows(2).any(|range| {
                let events = &report.flow_events[range[0]..range[1]];
                let held = events.iter().find_map(|event| match event {
                    FlowEvent::PeerCreditHeld {
                        at,
                        stream,
                        received,
                        available: 0,
                        used,
                    } if *received == 1024 * 1024 && *used == *received => Some((*at, *stream)),
                    _ => None,
                });
                let pending = events.iter().find_map(|event| match event {
                    FlowEvent::CapacityPending {
                        at,
                        stream,
                        available: 0,
                        sent,
                    } if *sent >= 1024 * 1024 => Some((*at, *stream)),
                    _ => None,
                });
                let released = events.iter().find_map(|event| match event {
                    FlowEvent::PeerCreditReleased {
                        at,
                        stream,
                        released,
                        ..
                    } if *released == 1024 * 1024 => Some((*at, *stream)),
                    _ => None,
                });
                let complete = events.iter().any(
                |event| matches!(event,FlowEvent::PeerEof{received,..} if *received==2*1024*1024),
            );
                match (held, pending, released) {
                    (Some((held, a)), Some((pending, b)), Some((released, c)))
                        if a == b && b == c && complete =>
                    {
                        let pressure_began = held.max(pending);
                        session.periods.iter().any(|period| {
                            period.check_started >= pressure_began
                                && period.check_started <= released
                        })
                    }
                    _ => false,
                }
            })
        });
        require(
            network_overlap && cpu_overlap && flow_overlap,
            "a normal session window lacks real handshake/verification/flow coexistence; no shared qualification",
        )?;
    }
    Ok(())
}
