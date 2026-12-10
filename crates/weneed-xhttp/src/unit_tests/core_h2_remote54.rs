// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Private finite fault peer. It never replaces XHTTP/VLESS routing or a Core.
use crate::h2_legacy_reset_test_proof::RequestIdentity;
use bytes::Bytes;
use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
#[path = "local_source54.rs"]
mod local_source54;
pub use local_source54::{
    H2ErrorFact, LocalFaultIo, OriginalResult, OwnedFaultProof, UploadClose, current_cancel,
    with_local_cancel,
};
pub use local_source54::bind_io as bind_owned_io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    PacketGet,
    OnePost,
    UpPost,
    UpGet,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    BeforeHeadersRst,
    AfterPrefixRst,
    ProtocolReset,
    Physical,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoReady {
    None,
    BeforeVlessReady,
    AfterVlessReady,
}
#[derive(Clone, Debug)]
pub struct Plan {
    pub mode: &'static str,
    pub role: Role,
    pub fault: Fault,
    pub co_ready: CoReady,
}
#[derive(Clone)]
pub struct Fact {
    pub phase: &'static str,
    pub at: Instant,
    pub request: Option<RequestIdentity>,
    pub stream: Option<u32>,
    pub detail: String,
}

impl std::fmt::Debug for Fact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fact")
            .field("phase", &self.phase)
            .field("at", &self.at)
            .field("request", &self.request)
            .field("stream", &self.stream)
            .field("detail", &self.detail)
            .finish()
    }
}
#[derive(Clone, Debug)]
struct Injection {
    request: RequestIdentity,
    at: Instant,
    returned: Instant,
}
#[derive(Clone, Debug)]
pub struct TcpCut {
    pub local: Option<SocketAddr>,
    pub peer: Option<SocketAddr>,
    pub h2_owner: Option<u64>,
    pub physical_instances: u64,
    pub invoked: Instant,
    pub returned: Instant,
    pub result: Result<(), io::ErrorKind>,
}
type ReceiptOwner = (
    Weak<Mutex<Vec<crate::xhttp_h2_parent::H2RequestJoinReceipt>>>,
    Weak<Script>,
);

#[derive(Default)]
struct Index {
    paths: BTreeMap<String, Weak<Script>>,
    servers: BTreeMap<SocketAddr, Weak<Script>>,
    cores: BTreeMap<SocketAddr, Weak<Script>>,
    receipt_owners: BTreeMap<usize, ReceiptOwner>,
}
fn index() -> &'static Mutex<Index> {
    static INDEX: OnceLock<Mutex<Index>> = OnceLock::new();
    INDEX.get_or_init(Mutex::default)
}
pub struct Registration {
    pub script: Arc<Script>,
    path: String,
}
impl Registration {
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn new(plan: Plan) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = format!(
            "/core54-{}-{}/",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let script = Arc::new(Script {
            plan,
            path: path.clone(),
            facts: Mutex::new(Vec::new()),
            invalid: AtomicBool::new(false),
            claimed: AtomicBool::new(false),
            trigger: AtomicBool::new(false),
            fired: AtomicBool::new(false),
            changed: Notify::new(),
            io_waker: Mutex::new(None),
            core_waker: Mutex::new(None),
            pause_core: AtomicBool::new(false),
            read_release: AtomicBool::new(false),
            error_held: AtomicBool::new(false),
            physical_claimed: AtomicBool::new(false),
            core_success: AtomicBool::new(false),
            abandoned: AtomicBool::new(false),
            receipts: Mutex::new(Vec::new()),
            read_errors: Mutex::new(Vec::new()),
            injection: Mutex::new(None),
            owned_sources: Mutex::new(Vec::new()),
            physical_started: AtomicU64::new(0),
            physical_h2_owner: OnceLock::new(),
            cut: Mutex::new(None),
            operations: Mutex::new(Vec::new()),
        });
        index()
            .lock()
            .unwrap()
            .paths
            .insert(path.clone(), Arc::downgrade(&script));
        Self { script, path }
    }
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn bind(&self, server: SocketAddr, core: SocketAddr) {
        let mut idx = index().lock().unwrap();
        idx.servers.insert(server, Arc::downgrade(&self.script));
        idx.cores.insert(core, Arc::downgrade(&self.script));
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        self.script.release_failure();
        let mut idx = index().lock().unwrap();
        idx.paths.remove(&self.path);
        idx.servers
            .retain(|_, v| v.upgrade().is_some_and(|s| !Arc::ptr_eq(&s, &self.script)));
        idx.cores
            .retain(|_, v| v.upgrade().is_some_and(|s| !Arc::ptr_eq(&s, &self.script)));
        idx.receipt_owners
            .retain(|_, (_, v)| v.upgrade().is_some_and(|s| !Arc::ptr_eq(&s, &self.script)));
    }
}
#[must_use]
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn for_path(path: &str) -> Option<Arc<Script>> {
    index()
        .lock()
        .unwrap()
        .paths
        .iter()
        .find(|(prefix, _)| path.starts_with(prefix.as_str()))
        .and_then(|(_, weak)| weak.upgrade())
}
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn for_server(address: SocketAddr) -> Option<Arc<Script>> {
    index()
        .lock()
        .unwrap()
        .servers
        .get(&address)
        .and_then(Weak::upgrade)
}
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn for_core(address: SocketAddr) -> Option<Arc<Script>> {
    index()
        .lock()
        .unwrap()
        .cores
        .get(&address)
        .and_then(Weak::upgrade)
}
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn bind_receipt_owner(
    owner: &Arc<Mutex<Vec<crate::xhttp_h2_parent::H2RequestJoinReceipt>>>,
    script: &Arc<Script>,
) {
    index().lock().unwrap().receipt_owners.insert(
        Arc::as_ptr(owner) as usize,
        (Arc::downgrade(owner), Arc::downgrade(script)),
    );
}
/// # Panics
///
/// Panics if an internal test-support invariant or setup step fails.
pub fn note_receipt(
    owner: &Arc<Mutex<Vec<crate::xhttp_h2_parent::H2RequestJoinReceipt>>>,
    receipt: &crate::xhttp_h2_parent::H2RequestJoinReceipt,
    original_long_get: bool,
) {
    let script = index()
        .lock()
        .unwrap()
        .receipt_owners
        .get(&(Arc::as_ptr(owner) as usize))
        .and_then(|(weak, script)| {
            weak.upgrade()
                .filter(|actual| Arc::ptr_eq(actual, owner))
                .and_then(|_| script.upgrade())
        });
    if let Some(script) = script {
        if script.plan.mode == "packet-up" && !original_long_get {
            return;
        }
        let mut receipts = script.receipts.lock().unwrap();
        if !receipts.iter().any(|r| r.same_request(receipt)) {
            if receipts.len() == 16 {
                script.invalid.store(true, Ordering::Release);
            } else {
                receipts.push(receipt.clone());
            }
        }
    }
}
#[derive(Clone)]
pub struct ReadErrorFact {
    pub at: Instant,
    pub validated: bool,
    pub kind: io::ErrorKind,
    pub returned_kind: io::ErrorKind,
    pub category_present: bool,
    pub peer_protocol_reset: Option<u64>,
    pub detail: String,
}

impl std::fmt::Debug for ReadErrorFact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadErrorFact")
            .field("at", &self.at)
            .field("validated", &self.validated)
            .field("kind", &self.kind)
            .field("returned_kind", &self.returned_kind)
            .field("category_present", &self.category_present)
            .field("peer_protocol_reset", &self.peer_protocol_reset)
            .field("detail", &self.detail)
            .finish()
    }
}
#[derive(Clone)]
pub struct OperationFact {
    pub at: Instant,
    pub session: u64,
    pub operation: &'static str,
    pub error: Option<io::ErrorKind>,
    pub detail: String,
}

impl std::fmt::Debug for OperationFact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationFact")
            .field("at", &self.at)
            .field("session", &self.session)
            .field("operation", &self.operation)
            .field("error", &self.error)
            .field("detail", &self.detail)
            .finish()
    }
}
pub struct Script {
    pub plan: Plan,
    path: String,
    facts: Mutex<Vec<Fact>>,
    invalid: AtomicBool,
    claimed: AtomicBool,
    trigger: AtomicBool,
    fired: AtomicBool,
    changed: Notify,
    io_waker: Mutex<Option<Waker>>,
    core_waker: Mutex<Option<Waker>>,
    pause_core: AtomicBool,
    read_release: AtomicBool,
    error_held: AtomicBool,
    physical_claimed: AtomicBool,
    core_success: AtomicBool,
    abandoned: AtomicBool,
    receipts: Mutex<Vec<crate::xhttp_h2_parent::H2RequestJoinReceipt>>,
    read_errors: Mutex<Vec<ReadErrorFact>>,
    injection: Mutex<Option<Injection>>,
    owned_sources: Mutex<Vec<OwnedFaultProof>>,
    physical_started: AtomicU64,
    physical_h2_owner: OnceLock<u64>,
    cut: Mutex<Option<TcpCut>>,
    operations: Mutex<Vec<OperationFact>>,
}
impl std::fmt::Debug for Script {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Remote54Script")
            .field("plan", &self.plan)
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}
impl Script {
    pub fn test_path84(&self) -> &str {
        &self.path
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn operation<T: std::fmt::Debug>(
        &self,
        session: u64,
        operation: &'static str,
        result: &io::Result<T>,
    ) {
        let detail = format!("{result:?}");
        let mut facts = self.operations.lock().unwrap();
        if facts.len() >= 16 || detail.len() > 2048 {
            self.invalid.store(true, Ordering::Release);
        } else {
            facts.push(OperationFact {
                at: Instant::now(),
                session,
                operation,
                error: result.as_ref().err().map(io::Error::kind),
                detail,
            });
        }
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn operations(&self) -> Vec<OperationFact> {
        self.operations.lock().unwrap().clone()
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn record(
        &self,
        phase: &'static str,
        request: Option<RequestIdentity>,
        stream: Option<u32>,
        detail: impl Into<String>,
    ) {
        let detail = detail.into();
        let mut facts = self.facts.lock().unwrap();
        if facts.len() >= 128 || detail.len() > 2048 {
            self.invalid.store(true, Ordering::Release);
        } else {
            facts.push(Fact {
                phase,
                at: Instant::now(),
                request,
                stream,
                detail,
            });
        }
        drop(facts);
        self.changed.notify_waiters();
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn facts(&self) -> Vec<Fact> {
        self.facts.lock().unwrap().clone()
    }
    pub fn invalid(&self) -> bool {
        self.invalid.load(Ordering::Acquire)
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn receipts(&self) -> Vec<crate::xhttp_h2_parent::H2RequestJoinReceipt> {
        self.receipts.lock().unwrap().clone()
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn read_errors(&self) -> Vec<ReadErrorFact> {
        self.read_errors.lock().unwrap().clone()
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn owned_sources(&self) -> Vec<OwnedFaultProof> {
        self.owned_sources.lock().unwrap().clone()
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn tcp_cut(&self) -> Option<TcpCut> {
        self.cut.lock().unwrap().clone()
    }
    pub fn physical_instances(&self) -> u64 {
        self.physical_started.load(Ordering::Acquire)
    }
    fn owned(
        &self,
        request: RequestIdentity,
        injected_at: Instant,
        result: OriginalResult,
    ) -> Option<OwnedFaultProof> {
        let proof = OwnedFaultProof::new(
            self.path.clone(),
            request,
            injected_at,
            Instant::now(),
            result,
        );
        let mut owned = self.owned_sources.lock().unwrap();
        if owned.len() == 8 {
            self.invalid.store(true, Ordering::Release);
            return None;
        }
        owned.push(proof.clone());
        Some(proof)
    }
    pub fn core_success(&self) {
        self.core_success.store(true, Ordering::Release);
        self.record(
            "original_Core_success_reply",
            None,
            None,
            "original complete reply committed",
        );
    }
    pub fn release_failure(&self) {
        self.abandoned.store(true, Ordering::Release);
        self.changed.notify_waiters();
        self.release_core();
    }
    #[must_use]
    pub fn capture_read_error(
        validated: bool,
        category_present: bool,
        error: &io::Error,
    ) -> ReadErrorFact {
        let peer_protocol_reset = error
            .get_ref()
            .and_then(|e| e.downcast_ref::<weneed_transport_core::downlink::DownlinkClientError>())
            .and_then(|e| match e {
                weneed_transport_core::downlink::DownlinkClientError::PeerReset(value) => {
                    Some(*value)
                }
                _ => None,
            });
        ReadErrorFact {
            at: Instant::now(),
            validated,
            kind: error.kind(),
            returned_kind: if !validated && category_present {
                io::ErrorKind::Other
            } else {
                error.kind()
            },
            category_present,
            peer_protocol_reset,
            detail: format!("{error:?}"),
        }
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn trigger(&self) {
        self.record("fixture_trigger", None, None, "real peer action requested");
        self.trigger.store(true, Ordering::Release);
        self.changed.notify_waiters();
        let wake = self.io_waker.lock().unwrap().clone();
        if let Some(wake) = wake {
            wake.wake();
        }
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub async fn wait_fact(
        &self,
        phase: &'static str,
        deadline: Instant,
    ) -> io::Result<Fact> {
        tokio::time::timeout_at(deadline.into(), async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.invalid() {
                    return Err(io::Error::other("remote54 observation overflow"));
                }
                if let Some(fact) = self.facts().into_iter().find(|f| f.phase == phase) {
                    return Ok(fact);
                }
                changed.await;
            }
        })
        .await
        .map_err(|_| io::Error::other("original fixture observation deadline"))?
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn release_core(&self) {
        // Error gate becomes ready before the whole original frontend future
        // is allowed to poll again, so its next poll can see both authorities.
        self.read_release.store(true, Ordering::Release);
        self.pause_core.store(false, Ordering::Release);
        self.changed.notify_waiters();
        let wake = self.core_waker.lock().unwrap().clone();
        if let Some(wake) = wake {
            wake.wake();
        }
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub async fn hold_real_captured_error(&self, fact: ReadErrorFact) {
        let validated = fact.validated;
        self.record(
            "original_read_error_captured",
            None,
            None,
            fact.detail.clone(),
        );
        {
            let mut errors = self.read_errors.lock().unwrap();
            if errors.len() == 4 {
                self.invalid.store(true, Ordering::Release);
            } else {
                errors.push(fact);
            }
        }
        let selected = matches!(
            (self.plan.co_ready, validated),
            (CoReady::BeforeVlessReady, false) | (CoReady::AfterVlessReady, true)
        );
        if !selected || self.error_held.swap(true, Ordering::AcqRel) {
            return;
        }
        self.pause_core.store(true, Ordering::Release);
        self.record(
            "original_error_delivery_held",
            None,
            None,
            format!("VLESS_validated={validated}"),
        );
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.read_release.load(Ordering::Acquire) {
                return;
            }
            changed.await;
        }
    }
}
#[derive(Clone)]
pub struct Request {
    pub script: Arc<Script>,
    pub identity: RequestIdentity,
    pub selected: bool,
}
tokio::task_local! {static REQUEST:Request;}
pub fn current() -> Option<Request> {
    REQUEST.try_with(Clone::clone).ok()
}
pub async fn scoped<T>(
    path: &str,
    identity: Option<RequestIdentity>,
    future: impl Future<Output = T>,
) -> T {
    let Some(script) = for_path(path) else {
        return future.await;
    };
    let Some(identity) = identity else {
        script.invalid.store(true, Ordering::Release);
        return future.await;
    };
    if script.physical_started.load(Ordering::Acquire) == 1 {
        let _ = script.physical_h2_owner.set(identity.physical_owner);
    }
    let role = match (script.plan.mode, identity.method.as_str()) {
        ("packet-up", "GET") => Role::PacketGet,
        ("stream-one", "POST") => Role::OnePost,
        ("stream-up", "POST") => Role::UpPost,
        ("stream-up", "GET") => Role::UpGet,
        _ => {
            return future.await;
        }
    };
    let selected = role == script.plan.role && !script.claimed.swap(true, Ordering::AcqRel);
    script.record(
        "original_request_routed",
        Some(identity.clone()),
        Some(identity.stream_id),
        format!("role={role:?};selected={selected}"),
    );
    REQUEST
        .scope(
            Request {
                script,
                identity,
                selected,
            },
            future,
        )
        .await
}
// Called only after original XHTTP validation, at the real headers producer.
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub async fn before_headers(respond: &mut h2::server::SendResponse<Bytes>) {
    if let Some(request) = current()
        && request.selected
        && request.script.plan.fault == Fault::BeforeHeadersRst
        && !request.script.fired.swap(true, Ordering::AcqRel)
    {
        if request.script.plan.co_ready == CoReady::BeforeVlessReady {
            loop {
                let changed = request.script.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if request.script.core_success.load(Ordering::Acquire)
                    || request.script.abandoned.load(Ordering::Acquire)
                {
                    break;
                }
                changed.await;
            }
        }
        let at = Instant::now();
        respond.send_reset(h2::Reason::INTERNAL_ERROR);
        let returned = Instant::now();
        *request.script.injection.lock().unwrap() = Some(Injection {
            request: request.identity.clone(),
            at,
            returned,
        });
        request.script.record(
            "server_rst_before_headers",
            Some(request.identity.clone()),
            Some(request.identity.stream_id),
            "actual send_reset(INTERNAL_ERROR) returned on original SendResponse",
        );
    }
}
pub async fn wait_stream_fault(request: Option<&Request>) {
    let Some(request) = request else {
        std::future::pending::<()>().await;
        return;
    };
    if !request.selected
        || !matches!(
            request.script.plan.fault,
            Fault::AfterPrefixRst | Fault::ProtocolReset
        )
    {
        std::future::pending::<()>().await;
        return;
    }
    loop {
        let changed = request.script.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if request.script.trigger.load(Ordering::Acquire)
            && !request.script.fired.load(Ordering::Acquire)
        {
            return;
        }
        changed.await;
    }
}
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn reset_stream(request: &Request, stream: &mut h2::SendStream<Bytes>) {
    if request.script.fired.swap(true, Ordering::AcqRel) {
        request.script.invalid.store(true, Ordering::Release);
        return;
    }
    let id = stream.stream_id().as_u32();
    let at = Instant::now();
    stream.send_reset(h2::Reason::INTERNAL_ERROR);
    let returned = Instant::now();
    if id != request.identity.stream_id {
        request.script.invalid.store(true, Ordering::Release);
    }
    *request.script.injection.lock().unwrap() = Some(Injection {
        request: request.identity.clone(),
        at,
        returned,
    });
    request.script.record(
        "server_rst_after_prefix",
        Some(request.identity.clone()),
        Some(id),
        "actual send_reset(INTERNAL_ERROR) returned on original SendStream",
    );
}
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn header_send_result(result: &Result<h2::SendStream<Bytes>, h2::Error>) {
    let Some(request) = current() else {
        return;
    };
    let Err(error) = result else {
        return;
    };
    let injection = request.script.injection.lock().unwrap().clone();
    if let Some(injection) = injection {
        let fact = H2ErrorFact::capture(error);
        if request.selected
            && request.script.plan.fault == Fault::BeforeHeadersRst
            && injection.request == request.identity
            && injection.returned <= Instant::now()
            && !fact.remote()
            && !fact.io()
            && !fact.goaway()
            && !fact.truncated
        {
            request.script.owned(
                request.identity,
                injection.at,
                OriginalResult::HeaderSendError(fact),
            );
        }
    }
}
#[must_use]
pub fn header_failure_proof() -> Option<OwnedFaultProof> {
    let request = current()?;
    request.script.owned_sources().into_iter().find(|p| {
        p.request == request.identity && matches!(p.result, OriginalResult::HeaderSendError(_))
    })
}
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub fn owned_poll_reset(
    result: &Result<h2::Reason, h2::Error>,
    stream: u32,
) -> Option<OwnedFaultProof> {
    let request = current()?;
    if stream != request.identity.stream_id {
        return None;
    }
    if let Ok(reason) = result {
        let injection = request.script.injection.lock().unwrap().clone()?;
        if request.selected
            && request.script.plan.fault == Fault::AfterPrefixRst
            && injection.request == request.identity
            && *reason == h2::Reason::INTERNAL_ERROR
        {
            return request.script.owned(
                request.identity,
                injection.at,
                OriginalResult::PollResetReason(*reason),
            );
        }
    }
    if let Err(error) = result {
        return owned_physical_error(&request, error, "poll_reset");
    }
    None
}
pub fn owned_recv_error(error: &h2::Error, stream: u32) -> Option<OwnedFaultProof> {
    let request = current()?;
    if stream != request.identity.stream_id {
        return None;
    }
    owned_physical_error(&request, error, "recv_data")
}
fn owned_physical_error(
    request: &Request,
    error: &h2::Error,
    operation: &'static str,
) -> Option<OwnedFaultProof> {
    let cut = request.script.tcp_cut()?;
    let facts = H2ErrorFact::capture(error);
    if request.script.plan.fault != Fault::Physical
        || cut.result.is_err()
        || cut.physical_instances != 1
        || cut.h2_owner != Some(request.identity.physical_owner)
        || cut.local.is_none()
        || cut.peer.is_none()
        || !facts.io()
        || facts.truncated
    {
        return None;
    }
    request.script.owned(
        request.identity.clone(),
        cut.invoked,
        OriginalResult::PhysicalH2Error {
            operation,
            error: facts,
        },
    )
}
/// # Errors
///
/// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
pub fn protocol_reset_bytes(request: &Request, stream: u32) -> io::Result<Bytes> {
    if request.script.fired.swap(true, Ordering::AcqRel) {
        return Err(io::Error::other("duplicate fault"));
    }
    let frame = weneed_transport_core::downlink::DownlinkFrame::new(
        weneed_transport_core::downlink::DownlinkFrameType::Reset,
        64,
        Vec::new(),
    )
    .map_err(io::Error::other)?;
    let bytes = frame.encode().map_err(io::Error::other)?;
    request.script.record(
        "server_protocol_reset",
        Some(request.identity.clone()),
        Some(stream),
        format!("actual encoded RESET value=64 bytes={}", bytes.len()),
    );
    Ok(Bytes::from(bytes))
}
/// # Panics
///
/// Panics if an internal synchronization lock is poisoned.
pub async fn poll_core<F: Future>(
    script: Option<Arc<Script>>,
    cancel: &weneed_reality_server_flight::CancellationToken,
    future: F,
) -> F::Output {
    let Some(script) = script else {
        return future.await;
    };
    let mut future = std::pin::pin!(future);
    let mut caller_cancelled = std::pin::pin!(cancel.cancelled());
    let mut observed = false;
    std::future::poll_fn(|cx| {
        *script.core_waker.lock().unwrap() = Some(cx.waker().clone());
        if script.pause_core.load(Ordering::Acquire) {
            return Poll::Pending;
        }
        if !observed
            && script.error_held.load(Ordering::Acquire)
            && script.read_release.load(Ordering::Acquire)
        {
            // CoreControl requests supervisor shutdown; its return is not
            // proof that the original session token has already been set.
            // The co-ready fixture waits on that actual authority before
            // allowing the original frontend future's next poll.
            if !script.abandoned.load(Ordering::Acquire)
                && caller_cancelled.as_mut().poll(cx).is_pending()
            {
                return Poll::Pending;
            }
            observed = true;
            script.record(
                "original_Core_poll_after_release",
                None,
                None,
                format!(
                    "caller_cancelled={};original_error_ready=true",
                    cancel.is_cancelled()
                ),
            );
        }
        future.as_mut().poll(cx)
    })
    .await
}
// The wrapper owns the same authenticated stream; no duplicate TCP handle,
// second registration, alternate TLS, or invented io::Error is introduced.
pub struct PhysicalIo {
    io: crate::reality_async::EstablishedRealityAsyncStream<rustls::ServerConnection>,
    script: Option<Arc<Script>>,
    selected: bool,
    diagnostic_tcp: Option<crate::h2_legacy_reset_test_proof::TcpTuple>,
}
impl PhysicalIo {
    pub fn new(
        io: crate::reality_async::EstablishedRealityAsyncStream<rustls::ServerConnection>,
        script: Option<Arc<Script>>,
    ) -> Self {
        if let Some(script) = &script {
            script.physical_started.fetch_add(1, Ordering::AcqRel);
        }
        let selected = script.as_ref().is_some_and(|s| {
            s.plan.fault == Fault::Physical && !s.physical_claimed.swap(true, Ordering::AcqRel)
        });
        // Copy addresses while the original authenticated TCP owner is live.
        // Disabled diagnostics do not query the socket or allocate metadata.
        let diagnostic_tcp = if crate::h2_diag_observe::enabled() {
            io.test_remote54_addresses().ok().map(|(server, client)| {
                crate::h2_legacy_reset_test_proof::TcpTuple { client, server }
            })
        } else {
            None
        };
        Self {
            io,
            script,
            selected,
            diagnostic_tcp,
        }
    }
    fn observe_io_error<T>(&self, phase: &'static str, result: &Poll<io::Result<T>>) {
        let Poll::Ready(Err(error)) = result else { return; };
        crate::h2_diag_observe::note_lifecycle_event("server:physical_io_error", || {
            let full = format!("{error:?}");
            let truncated = full.chars().count() > 512;
            let detail: String = full.chars().take(512).collect();
            format!(
                "phase={phase};tcp={:?};kind={:?};os={:?};error={detail};truncated={truncated}",
                self.diagnostic_tcp, error.kind(), error.raw_os_error(),
            )
        });
    }
    fn before_poll(&mut self, cx: &Context<'_>) {
        if let Some(script) = &self.script
            && self.selected
        {
            *script.io_waker.lock().unwrap() = Some(cx.waker().clone());
            if script.trigger.load(Ordering::Acquire)
                && !script.fired.swap(true, Ordering::AcqRel)
            {
                let endpoints = self.io.test_remote54_addresses();
                let invoked = Instant::now();
                let result = self.io.test_remote54_shutdown().map_err(|e| e.kind());
                let returned = Instant::now();
                let (local, peer) = match endpoints {
                    Ok((local, peer)) => (Some(local), Some(peer)),
                    Err(_) => (None, None),
                };
                let cut = TcpCut {
                    local,
                    peer,
                    h2_owner: script.physical_h2_owner.get().copied(),
                    physical_instances: script.physical_started.load(Ordering::Acquire),
                    invoked,
                    returned,
                    result,
                };
                *script.cut.lock().unwrap() = Some(cut.clone());
                script.record("original_TCP_shutdown", None, None, format!("{cut:?}"));
            }
        }
    }
}
impl AsyncRead for PhysicalIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.before_poll(cx);
        let result = self.io.poll_read_native_h2(cx, buf);
        self.observe_io_error("read", &result);
        result
    }
}
impl AsyncWrite for PhysicalIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.before_poll(cx);
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        self.observe_io_error("write", &result);
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.before_poll(cx);
        let result = Pin::new(&mut self.io).poll_flush(cx);
        self.observe_io_error("flush", &result);
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_shutdown(cx);
        self.observe_io_error("shutdown", &result);
        result
    }
}
