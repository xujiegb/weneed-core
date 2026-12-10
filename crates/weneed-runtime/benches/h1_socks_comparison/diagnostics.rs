// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Explicit failure-only diagnostic output. Never writes role stderr/stdout.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use weneed_runtime::{H1ClientDiagnosticEvent, H1ClientDiagnostics, PlatformNetwork};

use super::common::Context;

pub struct ClientDiagnostics {
    sink: Arc<H1ClientDiagnostics>,
    path: PathBuf,
}

impl ClientDiagnostics {
    pub fn prepare(
        context: &Context,
        platform: PlatformNetwork,
    ) -> io::Result<(PlatformNetwork, Option<Self>)> {
        let Some(directory) = std::env::var_os("WENEED_H1_CLIENT_DIAGNOSTICS_DIR") else {
            return Ok((platform, None));
        };
        let directory = PathBuf::from(directory);
        if !directory.is_absolute() || !directory.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "diagnostic directory must be existing and absolute",
            ));
        }
        let sink = H1ClientDiagnostics::new(256)?;
        let path = directory.join(format!("{}-client.tsv", context.phase));
        if path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "diagnostic output already exists",
            ));
        }
        Ok((
            platform.with_h1_diagnostics(Arc::clone(&sink)),
            Some(Self { sink, path }),
        ))
    }

    pub fn finish(self, context: &Context) -> io::Result<()> {
        let report = self.sink.take_report();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.path)?;
        writeln!(
            file,
            "schema=1\trun={}\tphase={}\tcapacity={}\tobserved={}\tdropped={}\tclock=client_process_epoch\tqualification_override=false",
            context.config.run_id, context.phase, report.capacity, report.observed, report.dropped
        )?;
        let ns = |at: Instant| {
            at.checked_duration_since(context.config.epoch)
                .map(|elapsed| elapsed.as_nanos())
        };
        for record in report.records {
            match &record.event {
                H1ClientDiagnosticEvent::SocksFrontendFailure(failure) => {
                    writeln!(file,
                        "sequence={}\tkind=SocksFrontendFailure\tentry_id={}\tat_ns={:?}\tadmitted_ns={:?}\thandshake_deadline_ns={:?}\testablishment_deadline_ns={:?}\tpeer={:?}\tlocal={:?}\trecord_kind={:?}\tphase={:?}\toperation={}\tio_kind={:?}\traw_os_error={:?}\tsession_error={:?}\tdetail={:?}",
                        record.sequence, failure.entry_id, ns(failure.at), ns(failure.admitted_at),
                        failure.handshake_deadline.and_then(ns), failure.establishment_deadline.and_then(ns),
                        failure.socks_peer, failure.socks_local, failure.kind, failure.position.phase, failure.position.operation,
                        failure.io_kind, failure.raw_os_error, failure.session_error, failure)?;
                }
                H1ClientDiagnosticEvent::SyncRelayFailure(failure) => {
                    writeln!(file,
                        "sequence={}\tkind=SyncRelayFailure\trelay_id={}\tat_ns={:?}\tprotocol_session={:?}\tpeer={:?}\tlocal={:?}\tdetail={:?}",
                        record.sequence, failure.relay_id, ns(failure.at), failure.context.protocol_session(), failure.socks_peer, failure.socks_local, failure,
                    )?;
                }                H1ClientDiagnosticEvent::SyncEstablishmentFailure(failure) => {
                    writeln!(
                        file,
                        "sequence={}\tkind=SyncEstablishmentFailure\tobservation_id={}\tat_ns={:?}\tstarted_ns={:?}\tdeadline_ns={:?}\tprotocol_session={:?}\tadmission_parent_id={:?}\tdetail={:?}",
                        record.sequence,
                        failure.observation_id,
                        ns(failure.at),
                        ns(failure.started_at),
                        ns(failure.deadline),
                        failure.context.protocol_session(),
                        failure.admission_parent_id,
                        failure,
                    )?;
                }
                H1ClientDiagnosticEvent::BodyFailure(body) => {
                    writeln!(
                        file,
                        "sequence={}\tkind=BodyFailure\tat_ns={:?}\tborn_ns={:?}\tlast_used_ns={:?}\tdeadline_ns={:?}\touter_deadline_ns={:?}\tread_start_ns={:?}\tread_return_ns={:?}\tprotocol_session={:?}\tdetail={:?}",
                        record.sequence,
                        ns(body.at),
                        body.physical_born.and_then(ns),
                        body.physical_last_used.and_then(ns),
                        ns(body.deadline),
                        body.outer_deadline.and_then(ns),
                        body.last_read_started.and_then(ns),
                        body.last_read_returned.and_then(ns),
                        body.context
                            .as_ref()
                            .and_then(|context| context.protocol_session()),
                        body
                    )?;
                }
                H1ClientDiagnosticEvent::EstablishmentFailure(failure) => {
                    writeln!(
                        file,
                        "sequence={}\tkind=EstablishmentFailure\tat_ns={:?}\tdeadline_ns={:?}\tprotocol_session={:?}\tdetail={:?}",
                        record.sequence,
                        ns(failure.state.at),
                        ns(failure.state.deadline),
                        failure.context.protocol_session(),
                        failure
                    )?;
                }
                H1ClientDiagnosticEvent::RequestFailure(failure) => {
                    writeln!(
                        file,
                        "sequence={}\tkind=RequestFailure\tat_ns={:?}\tdeadline_ns={:?}\tborn_ns={:?}\tlifetime_deadline_ns={:?}\tprotocol_session={:?}\tdetail={:?}",
                        record.sequence,
                        ns(failure.at),
                        failure.deadline.and_then(ns),
                        failure.physical_born.and_then(ns),
                        failure.physical_lifetime_deadline.and_then(ns),
                        failure
                            .context
                            .as_ref()
                            .and_then(|context| context.protocol_session()),
                        failure
                    )?;
                }
                H1ClientDiagnosticEvent::ConnectFailure { at, event } => {
                    writeln!(
                        file,
                        "sequence={}\tkind=ConnectFailure\tat_ns={:?}\tdetail={:?}",
                        record.sequence,
                        ns(*at),
                        event
                    )?;
                }
            }
        }
        file.flush()
    }
}
