// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Endpoint-selected real H1 fault seams, compiled only for the H1 experiment tests.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::CancellationToken;
use crate::xhttp_h1_codec::H1Header;
use crate::xhttp_h1_server::H1ServerStreamEvent;

/// Read-only identity of the actual registry application and actor candidate.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DownlinkIdentity {
    pub application_generation: usize,
    pub sink_generation: u64,
}

#[derive(Clone, Debug)]
pub struct DownlinkHeadObservation {
    pub session_id: String,
    pub identity: DownlinkIdentity,
    pub connection_id: usize,
    pub status: u16,
    pub fencing: Option<String>,
    pub attempt: Option<String>,
    pub applied: Option<String>,
    pub bytes_written_before_head: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DownlinkWriteFault {
    Head,
    BodyChunk(usize),
}

#[derive(Clone, Debug)]
pub struct DownlinkWriteObservation {
    pub identity: DownlinkIdentity,
    pub connection_id: usize,
    pub chunk: usize,
    pub payload_len: usize,
    pub body_wire_bytes_before_chunk: u64,
}

/// Holds a selected real H1 response before its first HTTP response byte.
/// It never sends actor commands or changes fencing/replay state.
#[derive(Debug)]
pub struct DownlinkHeadGate {
    session: String,
    attempt: u64,
    point: DownlinkWriteFault,
    disconnect: AtomicBool,
    entered: CancellationToken,
    released: CancellationToken,
    records: Mutex<Vec<DownlinkHeadObservation>>,
    writes: Mutex<Vec<DownlinkWriteObservation>>,
}

#[derive(Clone, Debug)]
pub struct DownlinkHeadProbe {
    gate: Arc<DownlinkHeadGate>,
    identity: DownlinkIdentity,
    selected: Arc<AtomicBool>,
    connection_id: Arc<AtomicUsize>,
}

impl DownlinkHeadGate {
    #[must_use]
    pub fn new(session: &str, attempt: u64) -> Arc<Self> {
        Self::new_at(session, attempt, DownlinkWriteFault::Head)
    }

    #[must_use]
    pub fn new_at(session: &str, attempt: u64, point: DownlinkWriteFault) -> Arc<Self> {
        Arc::new(Self {
            session: session.to_owned(),
            attempt,
            point,
            disconnect: AtomicBool::new(false),
            entered: CancellationToken::new(),
            released: CancellationToken::new(),
            records: Mutex::new(Vec::new()),
            writes: Mutex::new(Vec::new()),
        })
    }

    pub fn for_downlink(
        self: &Arc<Self>,
        session: &str,
        identity: DownlinkIdentity,
    ) -> Option<DownlinkHeadProbe> {
        (session == self.session).then(|| DownlinkHeadProbe {
            gate: Arc::clone(self),
            identity,
            selected: Arc::new(AtomicBool::new(false)),
            connection_id: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub async fn wait_entered(&self) {
        self.entered.cancelled().await;
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn records(&self) -> Vec<DownlinkHeadObservation> {
        self.records.lock().expect("downlink head records").clone()
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn writes(&self) -> Vec<DownlinkWriteObservation> {
        self.writes.lock().expect("downlink write records").clone()
    }

    pub fn disconnect(&self) {
        self.disconnect.store(true, Ordering::SeqCst);
        self.released.cancel();
    }

    pub fn release(&self) {
        self.released.cancel();
    }
}

impl DownlinkHeadProbe {
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub async fn hold(
        self,
        connection_id: usize,
        status: u16,
        headers: &[H1Header],
        bytes_written_before_head: u64,
    ) -> bool {
        let value = |name: &str| {
            headers
                .iter()
                .find(|header| header.name().eq_ignore_ascii_case(name))
                .and_then(|header| std::str::from_utf8(header.value()).ok())
                .map(str::to_owned)
        };
        let observation = DownlinkHeadObservation {
            session_id: self.gate.session.clone(),
            identity: self.identity,
            connection_id,
            status,
            fencing: value("x-xhttp-reliable-downlink-fencing"),
            attempt: value("x-xhttp-reliable-downlink-attempt"),
            applied: value("x-xhttp-reliable-downlink-ack-applied"),
            bytes_written_before_head,
        };
        let expected = self.gate.attempt.to_string();
        let selected = observation.attempt.as_deref() == Some(expected.as_str());
        self.selected.store(selected, Ordering::SeqCst);
        self.connection_id.store(connection_id, Ordering::SeqCst);
        self.gate
            .records
            .lock()
            .expect("downlink head records")
            .push(observation);
        if !selected || self.gate.point != DownlinkWriteFault::Head {
            return false;
        }
        self.gate.entered.cancel();
        self.gate.released.cancelled().await;
        self.gate.disconnect.load(Ordering::SeqCst)
    }

    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub async fn hold_body(
        &self,
        chunk: usize,
        payload_len: usize,
        body_wire_bytes_before_chunk: u64,
    ) -> bool {
        if !self.selected.load(Ordering::SeqCst)
            || self.gate.point != DownlinkWriteFault::BodyChunk(chunk)
        {
            return false;
        }
        self.gate
            .writes
            .lock()
            .expect("downlink write records")
            .push(DownlinkWriteObservation {
                identity: self.identity,
                connection_id: self.connection_id.load(Ordering::SeqCst),
                chunk,
                payload_len,
                body_wire_bytes_before_chunk,
            });
        self.gate.entered.cancel();
        self.gate.released.cancelled().await;
        self.gate.disconnect.load(Ordering::SeqCst)
    }
}

#[derive(Clone, Debug)]
pub struct PacketHeadObservation {
    pub session_id: String,
    pub sequence: u64,
    pub connection_id: usize,
    pub status: u16,
    pub ack: Option<String>,
    pub payload_len: usize,
    pub payload_sha256: [u8; 32],
}

#[derive(Debug)]
pub struct PacketHeadGate {
    session: String,
    sequence: u64,
    taken: AtomicBool,
    disconnect: AtomicBool,
    entered: CancellationToken,
    released: CancellationToken,
    records: Mutex<Vec<PacketHeadObservation>>,
}

#[derive(Debug)]
pub struct PacketHeadProbe {
    gate: Arc<PacketHeadGate>,
    length: usize,
    digest: [u8; 32],
}

impl PacketHeadGate {
    #[must_use]
    pub fn new(session: &str, sequence: u64) -> Arc<Self> {
        Arc::new(Self {
            session: session.to_owned(),
            sequence,
            taken: AtomicBool::new(false),
            disconnect: AtomicBool::new(false),
            entered: CancellationToken::new(),
            released: CancellationToken::new(),
            records: Mutex::new(Vec::new()),
        })
    }

    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn for_packet(
        self: &Arc<Self>,
        session: &str,
        sequence: &str,
        payload: &[u8],
    ) -> Option<PacketHeadProbe> {
        if session != self.session || sequence.parse::<u64>().ok() != Some(self.sequence) {
            return None;
        }
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, payload);
        Some(PacketHeadProbe {
            gate: Arc::clone(self),
            length: payload.len(),
            digest: digest
                .as_ref()
                .try_into()
                .expect("SHA256 is exactly 32 bytes"),
        })
    }

    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub async fn wait_entered(&self) -> PacketHeadObservation {
        self.entered.cancelled().await;
        self.records
            .lock()
            .expect("packet gate records")
            .first()
            .expect("entered after record")
            .clone()
    }

    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn records(&self) -> Vec<PacketHeadObservation> {
        self.records.lock().expect("packet gate records").clone()
    }
    pub fn disconnect(&self) {
        self.disconnect.store(true, Ordering::SeqCst);
        self.released.cancel();
    }
    pub fn release(&self) {
        self.released.cancel();
    }
}

impl PacketHeadProbe {
    /// Returns true only for the selected original request's intentional loss.
    ///
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub async fn hold(
        self,
        connection_id: usize,
        status: u16,
        headers: &[H1Header],
    ) -> bool {
        let observation = PacketHeadObservation {
            session_id: self.gate.session.clone(),
            sequence: self.gate.sequence,
            connection_id,
            status,
            ack: headers
                .iter()
                .find(|header| header.name().eq_ignore_ascii_case("x-xhttp-packet-ack"))
                .and_then(|header| std::str::from_utf8(header.value()).ok())
                .map(str::to_owned),
            payload_len: self.length,
            payload_sha256: self.digest,
        };
        self.gate
            .records
            .lock()
            .expect("packet gate records")
            .push(observation);
        if self.gate.taken.swap(true, Ordering::SeqCst) {
            return false;
        }
        self.gate.entered.cancel();
        self.gate.released.cancelled().await;
        self.gate.disconnect.load(Ordering::SeqCst)
    }
}

#[derive(Debug)]
pub struct DownlinkConsumeGate {
    session: String,
    bound_session: Mutex<Option<String>>,
    paused: AtomicBool,
    entered: CancellationToken,
    released: CancellationToken,
    queue: Mutex<Option<tokio::sync::mpsc::WeakSender<H1ServerStreamEvent>>>,
}

impl DownlinkConsumeGate {
    #[must_use]
    pub fn new(session: &str) -> Arc<Self> {
        Arc::new(Self {
            session: session.to_owned(),
            bound_session: Mutex::new(None),
            paused: AtomicBool::new(false),
            entered: CancellationToken::new(),
            released: CancellationToken::new(),
            queue: Mutex::new(None),
        })
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn matches(&self, session: &str) -> bool {
        if !self.session.is_empty() && self.session != session {
            return false;
        }
        let mut bound = self.bound_session.lock().expect("consume gate session");
        bound.get_or_insert_with(|| session.to_owned()).as_str() == session
    }
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn session_id(&self) -> Option<String> {
        self.bound_session
            .lock()
            .expect("consume gate session")
            .clone()
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn set_queue(&self, sender: tokio::sync::mpsc::WeakSender<H1ServerStreamEvent>) {
        *self.queue.lock().expect("consume gate queue") = Some(sender);
    }
    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }
    pub async fn wait_entered(&self) {
        self.entered.cancelled().await;
    }
    pub fn release(&self) {
        self.paused.store(false, Ordering::SeqCst);
        self.released.cancel();
    }
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn queue_occupancy(&self) -> Option<(usize, usize)> {
        let sender = self
            .queue
            .lock()
            .expect("consume gate queue")
            .as_ref()?
            .upgrade()?;
        Some((
            sender.max_capacity() - sender.capacity(),
            sender.max_capacity(),
        ))
    }
    pub async fn hold(&self) {
        if self.paused.load(Ordering::SeqCst) {
            self.entered.cancel();
            self.released.cancelled().await;
        }
    }
}
