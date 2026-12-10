// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use weneed_reality_server_flight::CancellationToken;

pub const POLL: Duration = Duration::from_millis(10);
pub const IO: Duration = Duration::from_secs(15);
// Fixture watchdog, separate from every product timeout below.
pub const ROUND_LIMIT: Duration = Duration::from_mins(3);
pub const CAPACITY: usize = 2048;
pub const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
pub const NAME: &str = "www.microsoft.com";
pub const SHORT_ID: &str = "1020304050607080";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Short,
    Mixed,
    Churn,
}

impl Profile {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            "short" => Ok(Self::Short),
            "mixed" => Ok(Self::Mixed),
            "churn" => Ok(Self::Churn),
            _ => Err(fail("unknown H2 workload profile")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Short => "short",
            Self::Mixed => "mixed",
            Self::Churn => "churn",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shape {
    Fast,
    SlowUpload,
    SlowDownload,
    TargetThink,
    SlowBoth,
}

impl Shape {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fast => "fast",
            Self::SlowUpload => "slow-upload",
            Self::SlowDownload => "slow-download",
            Self::TargetThink => "target-think",
            Self::SlowBoth => "slow-both",
        }
    }

    pub const fn slow_upload(self) -> bool {
        matches!(self, Self::SlowUpload | Self::SlowBoth)
    }

    pub const fn slow_download(self) -> bool {
        matches!(self, Self::SlowDownload | Self::SlowBoth)
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub role: String,
    pub mode: String,
    pub client_mode: String,
    pub concurrency: usize,
    pub waves: usize,
    pub payload: usize,
    pub download: usize,
    pub profile: Profile,
    #[cfg(feature = "experimental-h2-async")]
    pub diagnostics: bool,
    #[cfg(not(feature = "experimental-h2-async"))]
    _diagnostics_storage: bool,
    pub scenario: Scenario,
}

fn parse_diagnostics(fields: &BTreeMap<String, String>) -> io::Result<bool> {
    let diagnostics = match fields.get("--diagnostics").map_or("off", String::as_str) {
        "off" => false,
        "on" => true,
        _ => return Err(fail("diagnostics must be off or on")),
    };
    Ok(diagnostics)
}

impl Config {
    pub fn parse(arguments: &[String]) -> io::Result<Self> {
        let mut args = arguments.iter().cloned();
        let mut fields = BTreeMap::new();
        while let Some(key) = args.next() {
            if key == "--bench" {
                continue;
            }
            let value = args.next().ok_or_else(|| fail("missing argument value"))?;
            if ![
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
            ]
            .contains(&key.as_str())
                || fields.insert(key, value).is_some()
            {
                return Err(fail("unknown or duplicate argument"));
            }
        }
        let get = |key: &str| {
            fields
                .get(key)
                .cloned()
                .ok_or_else(|| fail(format!("missing {key}")))
        };
        let role = get("--role")?;
        let mode = get("--mode")?;
        let client_mode = fields
            .get("--client-mode")
            .map_or("sync", String::as_str)
            .to_owned();
        if !["sync", "native"].contains(&client_mode.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "H2 client mode must be sync or native",
            ));
        }
        if client_mode == "native" && !cfg!(feature = "experimental-h2-async") {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "native H2 apparatus requires experimental-h2-async in the selected binary",
            ));
        }
        let concurrency = get("--concurrency")?.parse().map_err(fail)?;
        let waves = get("--waves")?.parse().map_err(fail)?;
        let payload = get("--payload-bytes")?.parse().map_err(fail)?;
        let download = fields
            .get("--download-bytes")
            .map_or(Ok(payload), |value| value.parse().map_err(fail))?;
        let diagnostics = parse_diagnostics(&fields)?;
        let scenario =
            Scenario::parse(fields.get("--scenario").map_or("ordinary", String::as_str))?;
        let profile = Profile::parse(fields.get("--profile").map_or("short", String::as_str))?;
        if !["target", "server", "client", "generator"].contains(&role.as_str())
            || !["packet-up", "stream-one", "stream-up"].contains(&mode.as_str())
            || ![1, 10, 30, 100, 1000].contains(&concurrency)
            || !(1..=5).contains(&waves)
            || !(16..=1_048_576).contains(&payload)
            || !(16..=1_048_576).contains(&download)
        {
            return Err(fail(
                "H2 apparatus requires a known role/mode, C1/C10/C30/C100/C1000, 1..5 waves and 16B..1MiB per direction",
            ));
        }
        if scenario != Scenario::Ordinary
            && (mode != "packet-up"
                || profile != Profile::Short
                || payload != 4096
                || download != 4096
                || waves != 1
                || diagnostics
                || concurrency != if scenario == Scenario::Cold { 1 } else { 1000 })
        {
            return Err(fail(
                "cold/return require P01 packet short 4096B, one-wave cohort, diag off, C1/capC1000",
            ));
        }
        Ok(Self {
            role,
            mode,
            client_mode,
            concurrency,
            waves,
            payload,
            download,
            profile,
            #[cfg(feature = "experimental-h2-async")]
            diagnostics,
            #[cfg(not(feature = "experimental-h2-async"))]
            _diagnostics_storage: diagnostics,
            scenario,
        })
    }

    pub const fn sessions(&self) -> usize {
        if matches!(self.scenario, Scenario::Return) {
            3006
        } else {
            self.concurrency * self.waves
        }
    }

    pub const fn cohort_count(&self) -> usize {
        if matches!(self.scenario, Scenario::Return) {
            9
        } else {
            self.waves
        }
    }
    pub const fn cohort(&self, index: usize) -> (usize, usize) {
        if matches!(self.scenario, Scenario::Return) {
            let base = index / 3 * 1002;
            match index % 3 {
                0 => (base, 1),
                1 => (base + 1, 1000),
                _ => (base + 1001, 1),
            }
        } else {
            (index * self.concurrency, self.concurrency)
        }
    }
    pub const fn wave_of(&self, ordinal: usize) -> usize {
        if matches!(self.scenario, Scenario::Return) {
            ordinal / 1002 * 3
                + match ordinal % 1002 {
                    0 => 0,
                    1..=1000 => 1,
                    _ => 2,
                }
        } else {
            ordinal / self.concurrency
        }
    }
    pub const fn shape(&self, ordinal: usize) -> Shape {
        match self.profile {
            Profile::Short | Profile::Churn => Shape::Fast,
            Profile::Mixed => match ordinal % 5 {
                0 => Shape::Fast,
                1 => Shape::SlowUpload,
                2 => Shape::SlowDownload,
                3 => Shape::TargetThink,
                _ => Shape::SlowBoth,
            },
        }
    }
}

#[derive(Clone)]
pub struct Context {
    pub config: Config,
    pub round: String,
    pub fields: BTreeMap<String, String>,
}

impl Context {
    pub fn prepare(config: &Config, command: &str) -> io::Result<Self> {
        let mut fields = BTreeMap::new();
        for part in command.split('|').skip(1) {
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| fail("invalid PREPARE field"))?;
            if !["round", "target", "server", "socks", "public_key"].contains(&key)
                || fields.insert(key.to_owned(), value.to_owned()).is_some()
            {
                return Err(fail("unknown or duplicate PREPARE field"));
            }
        }
        let round = fields
            .get("round")
            .filter(|s| !s.is_empty() && s.len() <= 128)
            .cloned()
            .ok_or_else(|| fail("bounded round identity required"))?;
        Ok(Self {
            config: config.clone(),
            round,
            fields,
        })
    }

    pub fn address(&self, name: &str) -> io::Result<SocketAddr> {
        let address: SocketAddr = self.value(name)?.parse().map_err(fail)?;
        if !address.is_ipv4() || !address.ip().is_loopback() || address.port() == 0 {
            return Err(fail("role addresses must be nonzero IPv4 loopback"));
        }
        Ok(address)
    }

    pub fn value(&self, name: &str) -> io::Result<&str> {
        self.fields
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| fail(format!("missing {name}")))
    }
}

#[derive(Clone, Default)]
pub struct Control {
    pub drain: CancellationToken,
    pub abort: CancellationToken,
    commands: std::sync::Arc<std::sync::Mutex<CommandSlot>>,
}

#[derive(Default)]
pub struct Summary {
    pub accepted: usize,
    pub completed: usize,
    pub failed: usize,
    pub joined: usize,
    pub clean: bool,
    pub expected: usize,
    pub up_bytes: usize,
    pub down_bytes: usize,
    pub data_valid: Option<bool>,
}

pub fn emit(context: &Context, event: &str, fields: &str) {
    println!(
        "H2_ROLE_{event}|role={}|round={}|mode={}|client_mode={}|profile={}|pid={}|{fields}",
        context.config.role,
        field(&context.round),
        context.config.mode,
        context.config.client_mode,
        context.config.profile.as_str(),
        std::process::id()
    );
    let _ = io::stdout().flush();
}

pub fn field(value: &str) -> String {
    value.replace(['|', '\r', '\n'], "_")
}

pub fn fail(value: impl std::fmt::Display) -> io::Error {
    io::Error::other(value.to_string())
}

pub fn hash(bytes: &[u8]) -> String {
    let mut result = String::with_capacity(64);
    for byte in digest(&SHA256, bytes).as_ref() {
        write!(&mut result, "{byte:02x}").expect("String writes are infallible");
    }
    result
}

pub fn payload(sequence: usize, size: usize) -> Vec<u8> {
    let identity = u64::try_from(sequence)
        .expect("bounded sequence")
        .to_be_bytes();
    let mut bytes = vec![0; size];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte =
            identity[index % identity.len()] ^ u8::try_from(index % 251).expect("modulo fits u8");
    }
    bytes[..8].copy_from_slice(&identity);
    bytes
}

pub fn base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    let mut bits = 0_u32;
    let mut count = 0;
    for byte in bytes {
        bits = (bits << 8) | u32::from(*byte);
        count += 8;
        while count >= 6 {
            count -= 6;
            output.push(char::from(TABLE[((bits >> count) & 63) as usize]));
        }
    }
    if count != 0 {
        output.push(char::from(TABLE[((bits << (6 - count)) & 63) as usize]));
    }
    output
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scenario {
    Ordinary,
    Cold,
    Return,
}
impl Scenario {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            "ordinary" => Ok(Self::Ordinary),
            "cold" => Ok(Self::Cold),
            "return" => Ok(Self::Return),
            _ => Err(fail("unknown scenario")),
        }
    }
}
#[derive(Clone, Copy, Debug)]
pub enum PhaseCommand {
    Cohort { index: usize },
    Checkpoint { id: usize, completed: usize },
}
#[derive(Default)]
struct CommandSlot {
    active: bool,
    queued: Option<PhaseCommand>,
}
impl Control {
    pub fn enqueue(&self, config: &Config, line: &str) -> io::Result<()> {
        if line.len() > 128 {
            return Err(fail("phase command too long"));
        }
        let mut parts = line.split('|');
        let verb = parts.next().unwrap_or("");
        let mut fields = BTreeMap::new();
        for part in parts {
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| fail("invalid phase field"))?;
            if fields
                .insert(key, value.parse::<usize>().map_err(fail)?)
                .is_some()
            {
                return Err(fail("duplicate phase field"));
            }
        }
        let command = match verb {
            "COHORT"
                if config.scenario == Scenario::Return
                    && config.role == "generator"
                    && fields.len() == 1 =>
            {
                let index = *fields
                    .get("index")
                    .ok_or_else(|| fail("cohort index missing"))?;
                if index >= 9 {
                    return Err(fail("cohort outside fixed P01 program"));
                }
                PhaseCommand::Cohort { index }
            }
            "CHECKPOINT"
                if config.scenario != Scenario::Ordinary
                    && ["client", "target"].contains(&config.role.as_str())
                    && fields.len() == 2 =>
            {
                let id = *fields
                    .get("id")
                    .ok_or_else(|| fail("checkpoint id missing"))?;
                let completed = *fields
                    .get("completed")
                    .ok_or_else(|| fail("checkpoint total missing"))?;
                if id >= 32 || completed > config.sessions() {
                    return Err(fail("checkpoint bound"));
                }
                PhaseCommand::Checkpoint { id, completed }
            }
            _ => return Err(fail("phase command is not valid for this scenario/role")),
        };
        let mut slot = self.commands.lock().map_err(fail)?;
        if slot.active {
            return Err(fail("previous phase command still active"));
        }
        slot.active = true;
        slot.queued = Some(command);
        Ok(())
    }
    pub fn has_active_command(&self) -> bool {
        self.commands.lock().unwrap().active
    }
    pub fn take_command(&self) -> Option<PhaseCommand> {
        self.commands.lock().unwrap().queued.take()
    }
    pub fn complete_command(&self) {
        let mut slot = self.commands.lock().unwrap();
        slot.active = false;
    }
}
