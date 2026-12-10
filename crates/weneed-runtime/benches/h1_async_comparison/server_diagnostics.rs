// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Optional value-only terminal output after the existing server owner joins.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use weneed_runtime::{H1ServerConnectionDiagnostics, XhttpH1PacketServerEndpoint};

use super::Context;

pub(super) struct ServerDiagnostics {
    sink: Arc<H1ServerConnectionDiagnostics>,
    path: PathBuf,
}

impl ServerDiagnostics {
    pub(super) fn prepare(
        server: &XhttpH1PacketServerEndpoint,
        context: &Context,
    ) -> io::Result<Option<Self>> {
        let Some(directory) = std::env::var_os("WENEED_H1_SERVER_DIAGNOSTICS_DIR") else {
            return Ok(None);
        };
        let directory = PathBuf::from(directory);
        if !directory.is_absolute() || !directory.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "server diagnostics require an existing absolute directory",
            ));
        }
        let path = directory.join(format!("{}-server.tsv", context.phase));
        if path.exists() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "server diagnostic output exists",
            ));
        }
        let sink = H1ServerConnectionDiagnostics::new(8192)?;
        server.set_connection_diagnostics(Arc::clone(&sink));
        Ok(Some(Self { sink, path }))
    }

    pub(super) fn finish(self, context: &Context) -> io::Result<()> {
        let report = self.sink.take_report();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(self.path)?;
        writeln!(
            file,
            "schema=1\trun={}\tphase={}\tcapacity={}\tobserved={}\tdropped={}\tclock=server_process_epoch\tqualification_override=false",
            context.config.run_id, context.phase, report.capacity, report.observed, report.dropped
        )?;
        let ns = |at: Instant| {
            at.checked_duration_since(context.config.epoch)
                .map(|elapsed| elapsed.as_nanos())
        };
        for record in report.records {
            writeln!(
                file,
                "connection={}\tlocal={:?}\tpeer={:?}\tat_ns={:?}\taccepted_ns={:?}\tborn_ns={:?}\tdeadline_ns={:?}\trequest_ns={:?}\tend={:?}\tphase={:?}\ttarget={:?}\tdetail={:?}",
                record.connection,
                record.local,
                record.peer,
                ns(record.at),
                ns(record.accepted_at),
                record.born.and_then(ns),
                record.lifetime_deadline.and_then(ns),
                record.last_request_at.and_then(ns),
                record.end,
                record.phase,
                record.last_request_target,
                record
            )?;
        }
        file.flush()
    }
}
