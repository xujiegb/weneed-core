// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Four-process real CoreHost/SOCKS -> Reality/H2 -> TCP comparison apparatus.
//! PREPARE / RUN(generator) / DRAIN / ABORT / EXIT use bounded role owners.
//! Sync remains the default; Native requires the explicit H2 feature and mode.

#[path = "h2_socks_comparison/common.rs"]
mod common;
#[path = "h2_socks_comparison/roles.rs"]
mod roles;
#[path = "runner_compat/mod.rs"]
mod runner_compat;
#[path = "h2_socks_comparison/traffic.rs"]
mod traffic;

use std::io::{self, BufRead};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use common::{Config, Context, Control, Summary, emit, fail};

struct Owner {
    context: Context,
    control: Control,
    worker: Option<JoinHandle<io::Result<Summary>>>,
}

impl Owner {
    fn start(&mut self, wait_ready: bool) -> io::Result<()> {
        if self.worker.is_some() {
            return Err(fail("role already running"));
        }
        let context = self.context.clone();
        let control = self.control.clone();
        let (ready, receiver) = mpsc::sync_channel(1);
        self.worker = Some(thread::Builder::new().name(format!("h2-{}-fixture", context.config.role))
            .spawn(move || {
                let result = match context.config.role.as_str() {
                    "target" => traffic::target(&context, &control, &ready),
                    "generator" => traffic::generator(&context, &control),
                    "server" => roles::server(&context, &control, &ready),
                    "client" => roles::client(&context, &control, &ready),
                    _ => unreachable!("validated role"),
                };
                match &result {
                    Ok(summary) => emit(&context, "ROUND", &format!("clean={}|expected={}|accepted={}|completed={}|failed={}|joined={}|up_bytes={}|down_bytes={}|data_valid={}", summary.clean, summary.expected, summary.accepted, summary.completed, summary.failed, summary.joined, if summary.data_valid.is_some() { summary.up_bytes.to_string() } else { "not_observed".to_owned() }, if summary.data_valid.is_some() { summary.down_bytes.to_string() } else { "not_observed".to_owned() }, summary.data_valid.map_or_else(|| "not_observed".to_owned(), |valid| valid.to_string()))),
                    Err(error) => {
                        let _ = ready.try_send(Err(error.to_string()));
                        emit(&context, "ERROR", &format!("stage=owner|detail={}", common::field(&error.to_string())));
                        emit(&context, "ROUND", &format!("clean=false|expected={}|completed=unknown|up_bytes=unknown|down_bytes=unknown|data_valid=unknown|owners_remaining=unknown|error=true", context.config.sessions()));
                    }
                }
                result
            })?);
        if wait_ready {
            let fields = receiver
                .recv_timeout(Duration::from_secs(20))
                .map_err(fail)?
                .map_err(fail)?;
            emit(&self.context, "READY", &fields);
        }
        Ok(())
    }

    fn finish(&mut self, abort: bool) -> io::Result<bool> {
        self.control.drain.cancel();
        if abort {
            self.control.abort.cancel();
        }
        let result = self
            .worker
            .take()
            .ok_or_else(|| fail("role has not started"))?
            .join()
            .map_err(|_| fail("fixture owner panicked"))?;
        let clean = result.as_ref().is_ok_and(|summary| summary.clean)
            && !abort
            && !self.control.has_active_command();
        emit(
            &self.context,
            "DRAIN",
            &format!(
                "clean={clean}|aborted={abort}|fixture_owner_joined=true|owners_remaining={}|product_cleanup_reported={}",
                if clean { "0" } else { "unknown" },
                result.is_ok()
            ),
        );
        result.map(|_| clean)
    }
}

impl Drop for Owner {
    fn drop(&mut self) {
        if self.worker.is_some() {
            self.control.abort.cancel();
            self.control.drain.cancel();
            let _ = self.finish(true);
        }
    }
}

fn run() -> io::Result<bool> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let (standard, arguments) = runner_compat::extract(
        &arguments,
        &[
            "--role",
            "--mode",
            "--client-mode",
            "--concurrency",
            "--waves",
            "--payload-bytes",
            "--download-bytes",
            "--profile",
            "--diagnostics",
            "--scenario",
        ],
        false,
    )
    .map_err(fail)?;
    if standard.list {
        runner_compat::print_listing(&["h2_socks_comparison"], &standard);
        return Ok(true);
    }
    if arguments.is_empty() {
        println!(
            "H2_ROLE_HARNESS|status=requires_explicit_role_and_supervisor|executed_sessions=0"
        );
        return Ok(true);
    }
    let config = Config::parse(&arguments)?;
    let mut owner: Option<Owner> = None;
    let mut all_clean = true;
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.starts_with("PREPARE|") {
            if owner.is_some() {
                return Err(fail("DRAIN the previous round before PREPARE"));
            }
            let mut next = Owner {
                context: Context::prepare(&config, &line)?,
                control: Control::default(),
                worker: None,
            };
            if config.role == "generator" {
                emit(&next.context, "READY", "address=none");
            } else {
                next.start(true)?;
            }
            owner = Some(next);
        } else {
            match line.as_str() {
                _ if line.starts_with("COHORT|") || line.starts_with("CHECKPOINT|") => {
                    let current = owner.as_ref().ok_or_else(|| fail("PREPARE required"))?;
                    if current.worker.is_none() {
                        return Err(fail("role worker must be started before phase command"));
                    }
                    current.control.enqueue(&current.context.config, &line)?;
                }
                "RUN" if config.role == "generator" => owner
                    .as_mut()
                    .ok_or_else(|| fail("PREPARE required"))?
                    .start(false)?,
                "DRAIN" | "ABORT" => {
                    let mut current = owner.take().ok_or_else(|| fail("no prepared round"))?;
                    all_clean &= current.finish(line == "ABORT")?;
                }
                "EXIT" if owner.is_none() => return Ok(all_clean),
                _ => return Err(fail("invalid command or lifecycle order")),
            }
        }
    }
    if owner.is_some() {
        return Err(fail(
            "stdin ended with an owned round; forced cleanup requested",
        ));
    }
    Ok(all_clean)
}

fn main() {
    match run() {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(error) => {
            eprintln!("H2_ROLE_FATAL|detail={}", common::field(&error.to_string()));
            std::process::exit(1);
        }
    }
}
