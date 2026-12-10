// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Private caller and original TLS-owner observations; no security decisions.
use weneed_reality_wire::RealityCertificateVerification;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Instant,
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Branch {
    AuthenticatedAccepted,
    AuthenticatedAlpnRejected,
    FallbackRejected,
    ConnectorTlsRejected,
    ConnectorOtherRejected,
}
#[derive(Clone, Debug)]
pub struct GateFact {
    pub at: Instant,
    pub branch: Branch,
    pub verification: Option<RealityCertificateVerification>,
    pub tls13: bool,
    pub alpn: Option<Vec<u8>>,
    pub invalid_certificate: bool,
    pub original_debug: String,
}
#[derive(Clone, Debug)]
pub struct SocketFact {
    pub id: usize,
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub created: Instant,
    pub dropped: Option<Instant>,
    pub plaintext_write_calls: usize,
    pub plaintext_queued: usize,
    pub peer_close_notify: Option<Instant>,
    pub plaintext_eof: Option<Instant>,
    pub transport_eof_return: Option<Instant>,
}
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub gates: Vec<GateFact>,
    pub sockets: Vec<SocketFact>,
    pub invalid: bool,
}
#[derive(Default)]
pub struct Probe {
    state: Mutex<Snapshot>,
}
fn registry() -> &'static Mutex<BTreeMap<SocketAddr, Weak<Probe>>> {
    static REGISTRY: OnceLock<Mutex<BTreeMap<SocketAddr, Weak<Probe>>>> = OnceLock::new();
    REGISTRY.get_or_init(Mutex::default)
}
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn find(address: SocketAddr) -> Option<Arc<Probe>> {
    registry()
        .lock()
        .unwrap()
        .get(&address)
        .and_then(Weak::upgrade)
}
pub struct Registration {
    pub probe: Arc<Probe>,
    address: SocketAddr,
}
impl Registration {
    #[must_use]
    /// # Panics
    ///
    /// Panics if an internal test-harness invariant assertion fails.
    pub fn new(address: SocketAddr) -> Self {
        let probe = Arc::new(Probe::default());
        assert!(
            registry()
                .lock()
                .unwrap()
                .insert(address, Arc::downgrade(&probe))
                .and_then(|w| w.upgrade())
                .is_none(),
            "duplicate live security fixture address"
        );
        Self { probe, address }
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        let mut registry = registry().lock().unwrap();
        if registry
            .get(&self.address)
            .and_then(Weak::upgrade)
            .is_some_and(|p| Arc::ptr_eq(&p, &self.probe))
        {
            registry.remove(&self.address);
        }
    }
}
impl Probe {
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn snapshot(&self) -> Snapshot {
        self.state.lock().unwrap().clone()
    }
    fn gate(&self, fact: GateFact) {
        let mut s = self.state.lock().unwrap();
        if s.gates.len() == 4
            || fact.alpn.as_ref().is_some_and(|v| v.len() > 255)
            || fact.original_debug.len() > 512
        {
            s.invalid = true;
        } else {
            s.gates.push(fact);
        }
    }
    fn socket(&self, local: SocketAddr, peer: SocketAddr) -> usize {
        let mut s = self.state.lock().unwrap();
        let id = s.sockets.len();
        if id >= 2 {
            s.invalid = true;
        } else {
            s.sockets.push(SocketFact {
                id,
                local,
                peer,
                created: Instant::now(),
                dropped: None,
                plaintext_write_calls: 0,
                plaintext_queued: 0,
                peer_close_notify: None,
                plaintext_eof: None,
                transport_eof_return: None,
            });
        }
        id
    }
    fn update(&self, id: usize, change: impl FnOnce(&mut SocketFact)) {
        let mut s = self.state.lock().unwrap();
        if let Some(socket) = s.sockets.get_mut(id).filter(|socket| socket.id == id) {
            change(socket);
        } else {
            s.invalid = true;
        }
    }
}
pub fn stream_gate(
    address: SocketAddr,
    branch: Branch,
    stream: &crate::reality_async::EstablishedRealityAsyncStream,
) {
    if let Some(probe) = find(address) {
        probe.gate(GateFact {
            at: Instant::now(),
            branch,
            verification: Some(stream.reality_verification()),
            tls13: stream.negotiated_protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3),
            alpn: stream.negotiated_alpn().map(<[u8]>::to_vec),
            invalid_certificate: false,
            original_debug: String::new(),
        });
    }
}
pub fn connector_error(address: SocketAddr, error: &crate::RealityClientRuntimeError) {
    if let Some(probe) = find(address) {
        let (branch, invalid_certificate) = match error {
            crate::RealityClientRuntimeError::Tls(error) => (
                Branch::ConnectorTlsRejected,
                matches!(error, rustls::Error::InvalidCertificate(_)),
            ),
            _ => (Branch::ConnectorOtherRejected, false),
        };
        let mut detail = format!("{error:?}");
        if detail.len() > 512 {
            let mut end = 512;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
        }
        probe.gate(GateFact {
            at: Instant::now(),
            branch,
            verification: None,
            tls13: false,
            alpn: None,
            invalid_certificate,
            original_debug: detail,
        });
    }
}

// This is the LAST field of RustlsAsyncStream. Rust drops the original io/TLS
// fields first, then this guard. It does not own or duplicate the socket.
pub struct SocketGuard {
    probe: Arc<Probe>,
    id: usize,
}
impl SocketGuard {
    #[must_use]
    pub fn attach(
        local: io::Result<SocketAddr>,
        peer: io::Result<SocketAddr>,
    ) -> Option<Self> {
        let (Ok(local), Ok(peer)) = (local, peer) else {
            return None;
        };
        let probe = find(peer)?;
        let id = probe.socket(local, peer);
        Some(Self { probe, id })
    }
    #[must_use]
    pub fn scope(&self) -> (Arc<Probe>, usize) {
        (self.probe.clone(), self.id)
    }
    pub fn write(&self, count: usize) {
        self.probe.update(self.id, |s| {
            s.plaintext_write_calls += 1;
            s.plaintext_queued += count;
        });
    }
    pub fn plaintext_eof(&self) {
        self.probe.update(self.id, |s| {
            s.plaintext_eof.get_or_insert(Instant::now());
        });
    }
    pub fn transport_eof(&self) {
        self.probe.update(self.id, |s| {
            s.transport_eof_return.get_or_insert(Instant::now());
        });
    }
}
impl Drop for SocketGuard {
    fn drop(&mut self) {
        self.probe
            .update(self.id, |s| s.dropped = Some(Instant::now()));
    }
}
thread_local! {static CURRENT:RefCell<Option<(Arc<Probe>,usize)>>=const{RefCell::new(None)};}
struct Restore(Option<(Arc<Probe>, usize)>);
impl Drop for Restore {
    fn drop(&mut self) {
        let previous = self.0.take();
        CURRENT.with(|slot| *slot.borrow_mut() = previous);
    }
}
pub fn with_tls_scope<T>(scope: Option<(Arc<Probe>, usize)>, call: impl FnOnce() -> T) -> T {
    let previous = CURRENT.with(|slot| slot.replace(scope));
    let _restore = Restore(previous);
    call()
}
pub fn original_io_state(peer_has_closed: bool) {
    if peer_has_closed {
        let scope = CURRENT.with(|slot| slot.borrow().clone());
        if let Some((probe, id)) = scope {
            probe.update(id, |s| {
                s.peer_close_notify.get_or_insert(Instant::now());
            });
        }
    }
}
