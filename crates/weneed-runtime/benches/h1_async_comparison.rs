// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Process-separated, full-product H1 application-driver comparison fixture.
//!
//! The supervisor owns process lifetime and resource sampling. Each process
//! accepts PREPARE, RUN (generator only), DRAIN, ABORT and EXIT on stdin.
//! PREPARE fields are pipe-separated key=value pairs; role output uses the
//! `H1_ROLE_*` schema. No protocol implementation is duplicated in this fixture.

#[cfg(feature = "experimental-h1-async-client")]
#[path = "h1_async_comparison/ack_qualification.rs"]
mod ack_qualification;
#[path = "h1_async_comparison/client_generator.rs"]
mod client_generator;
#[path = "h1_async_comparison/common.rs"]
mod common;
mod runner_compat;
#[path = "h1_async_comparison/server_target.rs"]
mod server_target;

use std::io::{self, BufRead};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use common::{Config, Context, Control, Role, RoundSummary, emit, failure};

struct RoundOwner {
    context: Context,
    control: Control,
    handle: Option<JoinHandle<RoundSummary>>,
}

impl RoundOwner {
    fn prepare(context: Context) -> io::Result<Self> {
        let control = Control::default();
        let mut owner = Self {
            context,
            control,
            handle: None,
        };
        if owner.context.config.role == Role::Generator {
            emit(&owner.context, "READY", "address=none");
        } else {
            owner.start(true)?;
        }
        Ok(owner)
    }

    fn start(&mut self, wait_ready: bool) -> io::Result<()> {
        if self.handle.is_some() {
            return Err(failure("round owner is already running"));
        }
        let context = self.context.clone();
        let control = self.control.clone();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        self.handle = Some(
            thread::Builder::new()
                .name(format!("h1-{}-round-owner", context.config.role.name()))
                .spawn(move || {
                    let result = match context.config.role {
                        Role::Generator => client_generator::run_generator(&context, &control),
                        Role::Client => client_generator::run_client(&context, &control, &ready_tx),
                        Role::Server => server_target::run_server(&context, &control, &ready_tx),
                        Role::Target => server_target::run_target(&context, &control, &ready_tx),
                    };
                    let summary = match result {
                        Ok(summary) => summary,
                        Err(error) => {
                            let _ = ready_tx.try_send(Err(error.to_string()));
                            emit(
                                &context,
                                "ERROR",
                                &format!(
                                    "stage=round|detail={}",
                                    common::field(&error.to_string())
                                ),
                            );
                            RoundSummary::failed()
                        }
                    };
                    emit(&context, "ROUND", &summary.fields());
                    summary
                })?,
        );
        if wait_ready {
            match ready_rx.recv_timeout(Duration::from_secs(20)) {
                Ok(Ok(address)) => {
                    emit(&self.context, "READY", &format!("address={address}"));
                }
                result => {
                    self.control.abort.cancel();
                    self.control.drain.cancel();
                    let _ = self.finish(true);
                    return Err(failure(format!(
                        "role startup did not become ready: {result:?}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn finish(&mut self, abort: bool) -> io::Result<bool> {
        if abort {
            self.control.abort.cancel();
        }
        self.control.drain.cancel();
        let summary = match self.handle.take() {
            Some(handle) => handle.join().map_err(|_| failure("round owner panicked"))?,
            None => RoundSummary::failed(),
        };
        let clean = summary.clean && !abort;
        emit(
            &self.context,
            "DRAIN",
            &format!("clean={clean}|aborted={abort}|owners_remaining=0"),
        );
        Ok(clean)
    }
}

impl Drop for RoundOwner {
    fn drop(&mut self) {
        if self.handle.is_some() {
            self.control.abort.cancel();
            self.control.drain.cancel();
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }
}

// Keep the supervisor command protocol and owned round shutdown in one dispatcher.
#[allow(clippy::too_many_lines, reason = "benchmark CLI entrypoint parses arguments, dispatches roles, and prints structured metrics sequentially")]
fn run() -> io::Result<()> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let (standard, arguments) = runner_compat::extract(
        &raw,
        &[
            "--role",
            "--variant",
            "--client-mode",
            "--server-mode",
            "--ack-qualification",
            "--ack-qualification-dir",
            "--profile",
            "--concurrency",
            "--waves",
            "--payload-bytes",
            "--run-id",
        ],
        false,
    )
    .map_err(failure)?;
    if standard.list {
        runner_compat::print_listing(&["h1_async_comparison"], &standard);
        return Ok(());
    }
    if arguments.is_empty() {
        // A registered custom-harness target must not silently launch an
        // unsupervised workload during cargo test --all-targets.
        println!(
            "H1_ROLE_HARNESS|status=requires_explicit_role_and_supervisor|executed_sessions=0"
        );
        return Ok(());
    }
    let config = Config::parse(&arguments)?;
    let boot = Context::new(config.clone(), "none".to_owned(), None, None, None);
    emit(
        &boot,
        "BOOT",
        &format!(
            "schema=1|mode_schema=1|experimental_h1_async={}|experimental_h1_async_client={}|native_client_session_capacity={}|ipc=h1ac-v1|io_timeout_ms=30000|server_drain_ms=10000|server_abort_ms=2000",
            cfg!(feature = "experimental-h1-async"),
            cfg!(feature = "experimental-h1-async-client"),
            common::NATIVE_CLIENT_SESSION_CAPACITY
        ),
    );
    let mut owner: Option<RoundOwner> = None;
    let mut clean = true;
    let mut completed_rounds = 0_usize;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let command = common::Command::parse(&line)?;
        match command.name.as_str() {
            "PREPARE" => {
                if owner.is_some() {
                    return Err(failure("PREPARE requires the previous round to be drained"));
                }
                let phase = command.required("phase")?.to_owned();
                if !matches!(phase.as_str(), "warmup" | "measure") {
                    return Err(failure("phase must be warmup or measure"));
                }
                let context = Context::new(
                    config.clone(),
                    phase,
                    command.address("server")?,
                    command.address("target")?,
                    command.address("client")?,
                );
                owner = Some(RoundOwner::prepare(context)?);
            }
            "RUN" => {
                let current = owner
                    .as_mut()
                    .ok_or_else(|| failure("RUN requires PREPARE"))?;
                command.check_phase(&current.context.phase)?;
                if config.role != Role::Generator {
                    return Err(failure("RUN is only valid for generator"));
                }
                current.start(false)?;
            }
            "DRAIN" | "ABORT" => {
                let mut current = owner
                    .take()
                    .ok_or_else(|| failure("DRAIN requires PREPARE"))?;
                command.check_phase(&current.context.phase)?;
                clean &= current.finish(command.name == "ABORT")?;
                completed_rounds += 1;
            }
            "EXIT" => {
                if owner.is_some() {
                    return Err(failure("EXIT requires DRAIN of the active round"));
                }
                emit(
                    &boot,
                    "FINAL",
                    &format!(
                        "completed_rounds={completed_rounds}|clean={clean}|owners_remaining=0"
                    ),
                );
                return if clean {
                    Ok(())
                } else {
                    Err(failure("one or more rounds failed"))
                };
            }
            _ => return Err(failure("unknown control command")),
        }
    }
    Err(failure(
        "stdin closed before EXIT; active owner is aborted and joined",
    ))
}

fn main() {
    if let Err(error) = run() {
        eprintln!(
            "H1_ROLE_PROCESS_ERROR|detail={}",
            common::field(&error.to_string())
        );
        std::process::exit(4);
    }
}
