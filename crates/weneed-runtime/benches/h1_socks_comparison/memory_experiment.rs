// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Opt-in finite memory experiments. Files are observation barriers, never
//! protocol messages, and never extend any product I/O or shutdown deadline.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{
    AckQualificationMode, Config, Context, Control, Profile, Role, Variant, emit, failure,
};

const GATE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    None,
    Cold,
    Retention,
}

impl Mode {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            "none" => Ok(Self::None),
            "cold" => Ok(Self::Cold),
            "retention" => Ok(Self::Retention),
            _ => Err(failure("unknown memory experiment")),
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Cold => "cold",
            Self::Retention => "retention",
        }
    }
}

pub fn validate(config: &Config) -> io::Result<()> {
    if config.memory_experiment == Mode::None {
        if config.memory_control_dir.is_some() {
            return Err(failure(
                "memory control directory requires an explicit experiment",
            ));
        }
        return Ok(());
    }
    let (concurrency, waves) = match config.memory_experiment {
        Mode::Cold => (1, 6),
        Mode::Retention => (1000, 9),
        Mode::None => return Ok(()),
    };
    if config.profile != Profile::Short
        || config.variant != Variant::Baseline
        || config.ack_qualification != AckQualificationMode::None
        || config.concurrency != concurrency
        || config.waves != waves
        || config.payload_bytes != 4096
        || config.download_bytes != 4096
        || config
            .memory_control_dir
            .as_ref()
            .is_none_or(|path| !path.is_dir())
    {
        return Err(failure(
            "memory experiment requires its exact short/fixed-server/no-ACK/4096B schedule and an existing unique control directory",
        ));
    }
    Ok(())
}

pub fn enabled(context: &Context) -> bool {
    context.config.memory_experiment != Mode::None
}

pub fn segment_stage(wave: usize, suffix: &str) -> String {
    format!("segment-{:02}-{suffix}", wave + 1)
}

fn marker_path(context: &Context, role: Role, stage: &str, extension: &str) -> io::Result<PathBuf> {
    let directory = context
        .config
        .memory_control_dir
        .as_ref()
        .ok_or_else(|| failure("memory marker outside an explicit experiment"))?;
    if context.phase != "measure"
        || !stage
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(failure("invalid memory phase or stage"));
    }
    Ok(directory.join(format!(
        "{}.{}.{stage}.{extension}",
        context.phase,
        role.name()
    )))
}

pub fn marker_exists(context: &Context, role: Role, stage: &str) -> io::Result<bool> {
    let path = marker_path(context, role, stage, "ready")?;
    match fs::read_to_string(path) {
        Ok(record) => {
            let prefix = format!(
                "H1_MEMORY_GATE|schema=1|run={}|phase={}|role={}|stage={stage}|",
                context.config.run_id,
                context.phase,
                role.name()
            );
            if !record.starts_with(&prefix) {
                return Err(failure("memory marker identity mismatch"));
            }
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

pub fn publish(context: &Context, stage: &str, gated: bool, fields: &str) -> io::Result<()> {
    let path = marker_path(context, context.config.role, stage, "ready")?;
    let temporary = marker_path(context, context.config.role, stage, "pending")?;
    if path.exists() || marker_path(context, context.config.role, stage, "release")?.exists() {
        return Err(failure(
            "memory marker/release already exists before its observation",
        ));
    }
    let record = format!(
        "H1_MEMORY_GATE|schema=1|run={}|phase={}|role={}|stage={stage}|gate={gated}|mono_us={}|gate_timeout_ms=10000|{fields}\n",
        context.config.run_id,
        context.phase,
        context.config.role.name(),
        context.config.epoch.elapsed().as_micros(),
    );
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)?;
    file.write_all(record.as_bytes())?;
    file.flush()?;
    drop(file);
    fs::rename(temporary, path)?;
    emit(
        context,
        "MEMORY_STAGE",
        &format!("schema=1|stage={stage}|gate={gated}|gate_timeout_ms=10000|{fields}"),
    );
    Ok(())
}

pub struct Gate {
    stage: String,
    started: Instant,
}

impl Gate {
    pub fn new(context: &Context, stage: &str, fields: &str) -> io::Result<Self> {
        publish(context, stage, true, fields)?;
        Ok(Self {
            stage: stage.to_owned(),
            started: Instant::now(),
        })
    }

    pub fn poll(&self, context: &Context, control: &Control) -> io::Result<bool> {
        if control.abort.is_cancelled() {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "memory gate aborted",
            ));
        }
        if self.started.elapsed() >= GATE_TIMEOUT {
            return Err(failure(format!(
                "memory observation gate timed out: {}",
                self.stage
            )));
        }
        let path = marker_path(context, context.config.role, &self.stage, "release")?;
        match fs::read_to_string(path) {
            Ok(record) => {
                if record.trim() != context.config.run_id {
                    return Err(failure("memory release identity mismatch"));
                }
                emit(
                    context,
                    "MEMORY_RELEASE",
                    &format!(
                        "schema=1|stage={}|wait_us={}",
                        self.stage,
                        self.started.elapsed().as_micros()
                    ),
                );
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    pub fn wait(&self, context: &Context, control: &Control) -> io::Result<()> {
        while !self.poll(context, control)? {
            std::thread::sleep(super::POLL_INTERVAL);
        }
        Ok(())
    }

    pub async fn wait_async(&self, context: &Context, control: &Control) -> io::Result<()> {
        while !self.poll(context, control)? {
            tokio::time::sleep(super::POLL_INTERVAL).await;
        }
        Ok(())
    }
}

/// Remote roles publish progress after joining completed work; these are facts,
/// not gates, and never pause the server's absolute claim schedule.
pub fn remote_progress(context: &Context, completed: usize) -> io::Result<()> {
    if !enabled(context) {
        return Ok(());
    }
    for wave in 0..context.config.waves {
        let expected = context.config.wave_start(wave) + context.config.wave_concurrency(wave);
        if completed == expected {
            return publish(
                context,
                &segment_stage(wave, "complete"),
                false,
                &format!(
                    "completed={completed}|segment={}|segment_sessions={}",
                    wave + 1,
                    context.config.wave_concurrency(wave)
                ),
            );
        }
    }
    Ok(())
}
