// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Four-role CoreHost/SOCKS client comparison. Server and target reuse the
//! existing default-sync fixture. Only explicit zero-payload cancellation
//! qualification selects controlled remote retirement after local completion.
//!
//! The supervisor owns process lifetime and resource sampling. Each process
//! accepts PREPARE, RUN (generator only), DRAIN, ABORT and EXIT on stdin.
//! PREPARE fields are pipe-separated key=value pairs; role output uses the
//! `H1_ROLE_*` schema. No protocol implementation is duplicated in this fixture.

#[path = "h1_socks_comparison/ack_qualification.rs"]
mod ack_qualification;
#[path = "h1_socks_comparison/client.rs"]
mod client;
#[allow(
    dead_code,
    reason = "Share unchanged server/target utilities with the direct-API fixture"
)]
#[path = "h1_async_comparison/common.rs"]
mod common;
#[path = "h1_socks_comparison/diagnostics.rs"]
mod diagnostics;
#[path = "h1_socks_comparison/generator.rs"]
mod generator;
#[path = "h1_socks_comparison/memory_client.rs"]
mod memory_client;
#[path = "h1_socks_comparison/native_metrics.rs"]
mod native_metrics;
#[path = "h1_socks_comparison/reports.rs"]
mod reports;
mod runner_compat;
#[path = "h1_async_comparison/server_target.rs"]
mod server_target;

use std::io::{self, BufRead};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use common::{Config, Context, Control, Role, RoundSummary, emit, failure};

struct RoundOwner {
    context: Context,
    control: Control,
    ack_control: Option<Arc<ack_qualification::CoreSocksAckControl>>,
    remote_control: Option<Arc<server_target::RemoteFixtureControl>>,
    handle: Option<JoinHandle<RoundSummary>>,
}

impl RoundOwner {
    fn prepare(context: Context, cancel_phase_ms: Option<u64>) -> io::Result<Self> {
        let control = Control::default();
        let ack_control =
            ack_qualification::CoreSocksAckControl::from_context(&context, cancel_phase_ms)?;
        let remote_control = server_target::RemoteFixtureControl::from_context(&context)?;
        let mut owner = Self {
            context,
            control,
            ack_control,
            remote_control,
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
        let ack_control = self.ack_control.clone();
        let remote_control = self.remote_control.clone();
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        self.handle = Some(
            thread::Builder::new()
                .name(format!("h1-{}-round-owner", context.config.role.name()))
                .spawn(move || {
                    let result = match context.config.role {
                        Role::Generator => {
                            generator::run_generator(&context, &control, ack_control.as_ref())
                        }
                        Role::Client => {
                            client::run_client(&context, &control, &ready_tx, ack_control)
                        }
                        Role::Server => match remote_control {
                            Some(remote) => server_target::run_server_controlled_cancel(
                                &context, &control, &ready_tx, &remote,
                            ),
                            None => server_target::run_server_socks(&context, &control, &ready_tx),
                        },
                        Role::Target => match remote_control {
                            Some(remote) => server_target::run_target_controlled_cancel(
                                &context, &control, &ready_tx, &remote,
                            ),
                            None => server_target::run_target(&context, &control, &ready_tx),
                        },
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

fn parse_config(arguments: &[String]) -> io::Result<(Config, Option<u64>)> {
    let mut original = arguments.iter();
    let mut shared = Vec::new();
    let mut cancel_phase = None;
    let mut qualification = common::AckQualificationMode::None;
    while let Some(key) = original.next() {
        if key == "--bench" {
            shared.push(key.clone());
            continue;
        }
        let value = original
            .next()
            .ok_or_else(|| failure("missing explicit role argument value"))?;
        if key == "--ack-cancel-phase-ms" {
            let phase = value
                .parse::<u64>()
                .map_err(|_| failure("invalid ACK cancellation phase"))?;
            if ![0, 5, 10, 18].contains(&phase) || cancel_phase.replace(phase).is_some() {
                return Err(failure("duplicate or unsupported cancellation phase"));
            }
            continue;
        }
        shared.push(key.clone());
        if key == "--ack-qualification" {
            qualification = match value.as_str() {
                "none" => common::AckQualificationMode::None,
                "normal" => common::AckQualificationMode::Normal,
                "cancel" => common::AckQualificationMode::Cancel,
                _ => {
                    return Err(failure(
                        "SOCKS benchmark supports separate normal/cancel qualification only",
                    ));
                }
            };
            // The old fixture's cancellation design requires four waves. This
            // independent Core/SOCKS design validates one real Core per phase.
            shared.push(if qualification == common::AckQualificationMode::Cancel {
                "none".to_owned()
            } else {
                value.clone()
            });
        } else {
            shared.push(value.clone());
        }
    }
    let mut config = Config::parse(&shared)?;
    if config.variant != common::Variant::Baseline {
        return Err(failure("SOCKS comparison fixes the server to default_sync"));
    }
    if qualification == common::AckQualificationMode::Cancel {
        if config.concurrency != 1
            || config.waves != 1
            || config.payload_bytes != 4096
            || config.download_bytes != 4096
            || config.memory_experiment != common::memory_experiment::Mode::None
            || cancel_phase.is_none()
            || config
                .ack_qualification_dir
                .as_ref()
                .is_none_or(|path| !path.is_dir())
        {
            return Err(failure(
                "cancel qualification requires C1, one wave, 4096B identity, explicit phase and fresh existing output directory",
            ));
        }
        config.ack_qualification = qualification;
    } else if cancel_phase.is_some() {
        return Err(failure(
            "cancellation phase requires explicit cancel qualification",
        ));
    }
    Ok((config, cancel_phase))
}

// Keep the supervisor command protocol and owned round shutdown in one dispatcher.
#[allow(clippy::too_many_lines, reason = "H1 SOCKS comparison CLI entrypoint parses arguments and dispatches benchmark roles sequentially")]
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
            "--ack-cancel-phase-ms",
            "--profile",
            "--concurrency",
            "--waves",
            "--payload-bytes",
            "--download-bytes",
            "--memory-experiment",
            "--memory-control-dir",
            "--run-id",
        ],
        false,
    )
    .map_err(failure)?;
    if standard.list {
        runner_compat::print_listing(&["h1_socks_comparison"], &standard);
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
    let (config, cancel_phase_ms) = parse_config(&arguments)?;
    let boot = Context::new(config.clone(), "none".to_owned(), None, None, None);
    emit(
        &boot,
        "BOOT",
        &format!(
            "schema=2|mode_schema=2|entry=corehost_socks|experimental_h1_async={}|experimental_h1_async_client={}|native_client_session_capacity={}|ipc=socks5-v1|io_timeout_ms=30000|server_drain_ms=10000|server_abort_ms=2000|core_shutdown_ms=26000|listener_shutdown_ms=10000|report_drain_interval_ms=1|socks_auth=noauth|experimental_h1_async_socks={}|ack_cancel_phase_ms={}",
            cfg!(feature = "experimental-h1-async"),
            cfg!(feature = "experimental-h1-async-client"),
            common::NATIVE_CLIENT_SESSION_CAPACITY,
            cfg!(feature = "experimental-h1-async-socks"),
            cancel_phase_ms.map_or_else(|| "not_applicable".to_owned(), |phase| phase.to_string()),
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
                if config.memory_experiment != common::memory_experiment::Mode::None
                    && (phase != "measure" || completed_rounds != 0)
                {
                    return Err(failure(
                        "memory experiment requires one measure round and one Core lifetime",
                    ));
                }
                let context = Context::new(
                    config.clone(),
                    phase,
                    command.address("server")?,
                    command.address("target")?,
                    command.address("client")?,
                );
                owner = Some(RoundOwner::prepare(context, cancel_phase_ms)?);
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
            "ACK_COHORT_READY" | "ACK_RELEASE" => {
                let current = owner
                    .as_ref()
                    .ok_or_else(|| failure("ACK control requires an active PREPARE"))?;
                current
                    .ack_control
                    .as_ref()
                    .ok_or_else(|| {
                        failure("ACK command is outside an explicit qualification role")
                    })?
                    .handle_command(&command)?;
            }
            "REMOTE_ARM" | "REMOTE_STOP" => {
                let current = owner
                    .as_ref()
                    .ok_or_else(|| failure("remote fixture control requires an active PREPARE"))?;
                command.check_phase(&current.context.phase)?;
                current
                    .remote_control
                    .as_ref()
                    .ok_or_else(|| {
                        failure("remote fixture command is outside cancellation qualification")
                    })?
                    .handle_command(&command)?;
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
