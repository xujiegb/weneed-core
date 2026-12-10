// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Test-only exact original-body observation. No L1 state writes or ACK controls.
use crate::xhttp_h2_parent::H2StreamingBodyAbort;
#[cfg(windows)]
use crate::xhttp_h2_parent::asynchronous::NativeH2RegistryReport;
use crate::xhttp_h2_parent::asynchronous::{AsyncH2Body, NativeH2RequestReceipt};
use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;
use tokio::sync::watch;

pub const SESSION_CAP: usize = 2;
pub const BODY_CAP: usize = 16;
pub const EVENT_CAP: usize = 4096;
#[derive(Clone, Debug)]
pub struct OwnerProof {
    pub identity: u64,
    pub submitted: usize,
    pub acknowledged: usize,
    pub uncertain: usize,
    pub exact_acked: u64,
    pub unconfirmed: u64,
    pub live: bool,
    #[cfg(windows)]
    pub parent: Option<NativeH2RegistryReport>,
}
pub trait Owner: Send + Sync {
    fn proof(&self) -> OwnerProof;
}
#[derive(Default)]
pub struct Registry {
    entries: Mutex<BTreeMap<String, Arc<Probe>>>,
}
impl Registry {
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn register(&self, protocol: &str, owner: Weak<dyn Owner>) -> Arc<Probe> {
        let mut entries = self.entries.lock().unwrap();
        assert!(
            entries.len() < SESSION_CAP && !entries.contains_key(protocol),
            "c40 registry capacity/identity failure"
        );
        let probe = Arc::new(Probe {
            protocol: protocol.to_owned(),
            owner,
            state: Mutex::new(State::default()),
            changes: watch::channel(0).0,
        });
        entries.insert(protocol.to_owned(), Arc::clone(&probe));
        probe
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn find(&self, protocol: &str) -> io::Result<Arc<Probe>> {
        self.entries
            .lock()
            .unwrap()
            .get(protocol)
            .cloned()
            .ok_or_else(|| io::Error::other("actual protocol has no recovery probe"))
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn all(&self) -> Vec<Arc<Probe>> {
        self.entries.lock().unwrap().values().cloned().collect()
    }
}
#[derive(Clone)]
pub struct Event {
    pub at: Instant,
    pub kind: String,
    pub generation: u64,
    pub value: u64,
    pub detail: String,
}

impl std::fmt::Debug for Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Event")
            .field("at", &self.at)
            .field("kind", &self.kind)
            .field("generation", &self.generation)
            .field("value", &self.value)
            .field("detail", &self.detail)
            .finish()
    }
}
#[derive(Clone)]
pub struct Body {
    pub generation: u64,
    pub delivered: u64,
    #[cfg(windows)]
    pub at: Instant,
    #[cfg(windows)]
    pub receipt: NativeH2RequestReceipt,
    // Retain the original request completion state until this observation drops.
    #[cfg(not(windows))]
    _receipt: NativeH2RequestReceipt,
    #[cfg(windows)]
    abort: H2StreamingBodyAbort,
    // Retain the original streaming control through the same observation lifetime.
    #[cfg(not(windows))]
    _abort: H2StreamingBodyAbort,
}
#[derive(Default)]
struct State {
    bodies: Vec<Body>,
    events: Vec<Event>,
    delivered: u64,
    overflow: bool,
}
pub struct Probe {
    pub protocol: String,
    owner: Weak<dyn Owner>,
    state: Mutex<State>,
    changes: watch::Sender<u64>,
}
impl Probe {
    fn publish(&self) {
        self.changes.send_modify(|version| *version += 1);
    }
    fn record(&self, kind: &str, generation: u64, value: u64, detail: String) {
        let mut state = self.state.lock().unwrap();
        if state.events.len() == EVENT_CAP || detail.len() > 4096 {
            state.overflow = true;
        } else {
            state.events.push(Event {
                at: Instant::now(),
                kind: kind.into(),
                generation,
                value,
                detail,
            });
        }
        drop(state);
        self.publish();
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn body(&self, generation: u64, delivered: u64, body: &AsyncH2Body) {
        let mut state = self.state.lock().unwrap();
        if state.bodies.len() == BODY_CAP {
            state.overflow = true;
        } else {
            state.bodies.push(Body {
                generation,
                delivered,
                #[cfg(windows)]
                at: Instant::now(),
                #[cfg(windows)]
                receipt: body.request_receipt(),
                #[cfg(not(windows))]
                _receipt: body.request_receipt(),
                #[cfg(windows)]
                abort: body.abort_handle(),
                #[cfg(not(windows))]
                _abort: body.abort_handle(),
            });
        }
        drop(state);
        self.record("body", generation, delivered, String::new());
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn delivered(&self, delivered: u64) {
        self.state.lock().unwrap().delivered = delivered;
        self.record("delivered", 0, delivered, String::new());
    }
    pub fn frame(&self, generation: u64, kind: &str, value: u64, result: &str) {
        self.record(kind, generation, value, result.to_owned());
    }
    pub fn http(&self, result: Result<(u16, String), String>) {
        match result {
            Ok((status, headers)) => self.record("http", 0, u64::from(status), headers),
            Err(error) => self.record("http-error", 0, 0, error),
        }
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn proof(&self) -> io::Result<OwnerProof> {
        self.owner
            .upgrade()
            .map(|owner| owner.proof())
            .ok_or_else(|| io::Error::other("original session owner no longer live"))
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn events(&self) -> io::Result<Vec<Event>> {
        let state = self.state.lock().unwrap();
        if state.overflow {
            return Err(io::Error::other("c40 observation overflow"));
        }
        Ok(state.events.clone())
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn delivered_offset(&self) -> u64 {
        self.state.lock().unwrap().delivered
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn bodies(&self) -> Vec<Body> {
        self.state.lock().unwrap().bodies.clone()
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn wait_hello(
        &self,
        after_generation: u64,
        resume: u64,
        deadline: Instant,
    ) -> io::Result<Body> {
        let mut changed = self.changes.subscribe();
        loop {
            let events = self.events()?;
            for body in self.bodies() {
                if body.generation > after_generation
                    && body.delivered == resume
                    && events.iter().any(|event| {
                        event.generation == body.generation
                            && event.kind == "Hello"
                            && event.value >= resume
                            && event.detail.starts_with("Ok(")
                    })
                {
                    return Ok(body);
                }
            }
            tokio::time::timeout_at(deadline.into(), changed.changed())
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "original resumed body HELLO not observed",
                    )
                })?
                .map_err(|_| io::Error::other("recovery observation closed"))?;
        }
    }
    /// Request abort only on this actual body. The original h2 owner drops its
    /// `RecvStream`; wire RST must then be observed separately before qualification.
    ///
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    #[cfg(windows)]
    pub async fn abort_original(&self, deadline: Instant) -> io::Result<Body> {
        let body = self.bodies().last().cloned().ok_or_else(|| {
            io::Error::other("reliable body not observed: peer extension unsupported or failed")
        })?;
        let before = self.proof()?;
        if !before.live
            || before.submitted == 0
            || before.submitted != before.acknowledged
            || before.uncertain != 0
            || before.unconfirmed != 0
            || before.exact_acked == 0
        {
            return Err(io::Error::other(format!(
                "RST requires exact packet ACK with live original authorities: {before:?}"
            )));
        }
        let headers =
            tokio::time::timeout_at(deadline.into(), body.receipt.wait_test_response_headers())
                .await
                .map_err(|_| io::Error::other("headers observation timeout"))??;
        if headers.len() != 1
            || headers[0].status != 200
            || headers[0].response_path != "streaming_request"
        {
            return Err(io::Error::other(
                "original GET receipt does not identify one HTTP 200 body",
            ));
        }
        let parent = before
            .parent
            .ok_or_else(|| io::Error::other("parent observation absent"))?;
        if parent.h2_connections != 1 || parent.control_frames.io_instances_attached != 1 {
            return Err(io::Error::other(
                "single original connection proof missing; do not guess stream namespace",
            ));
        }
        let sequence = parent
            .control_frames
            .io_accepted
            .last_rst
            .map_or(0, |fact| fact.sequence);
        self.record(
            "rst-invoked",
            body.generation,
            self.delivered_offset(),
            format!("headers={headers:?};owner={before:?}"),
        );
        body.abort.abort();
        let joined = tokio::time::timeout_at(deadline.into(), body.receipt.wait_joined())
            .await
            .map_err(|_| io::Error::other("original GET owner join timeout"))?;
        if joined.is_panicked() {
            return Err(io::Error::other("original GET panicked"));
        }
        loop {
            let proof = self.proof()?;
            let parent = proof
                .parent
                .ok_or_else(|| io::Error::other("parent ended before RST observation"))?;
            if let Some(rst) = parent.control_frames.io_accepted.last_rst
                && rst.sequence > sequence
                && rst.stream_id == headers[0].stream_id
                && rst.error_code == 8
                && parent.h2_connections == 1
                && parent.control_frames.io_instances_attached == 1
            {
                if !proof.live {
                    return Err(io::Error::other(
                        "session authority cancelled during isolated body RST",
                    ));
                }
                self.record(
                    "rst-io-accepted",
                    body.generation,
                    self.delivered_offset(),
                    format!("rst={rst:?};join={joined:?};owner={proof:?}"),
                );
                return Ok(body);
            }
            if Instant::now() >= deadline {
                return Err(io::Error::other(
                    "original stream CANCEL not accepted by plaintext IO before deadline",
                ));
            }
            // Fixture observation poll, never a product ACK/retry timer.
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }
    #[cfg(windows)]
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn fresh_failure(&self) -> io::Result<String> {
        self.events()?.into_iter().find(|event| (event.kind == "http" && event.value == 409)
            || (event.kind == "Hello" && event.detail.starts_with("Err(HelloBehindResume")))
            .map(|event| format!("{event:?}"))
            .ok_or_else(|| io::Error::other("no exact HTTP409/HelloBehindResume fresh rejection; generic EOF/cancel/timeout is not qualification"))
    }
}
