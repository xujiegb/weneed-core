// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Only a uniquely registered local test fixture path can use this script.
//! Runs on the original authenticated server connection owner/runtime, after
//! its original h2 handshake. This is a transport fixture, not XHTTP/VLESS routing.
use super::{io, Arc, AsyncRead, AsyncWrite, Future, Bytes, oneshot, XhttpH2ConnectionPolicy, XhttpH2ConnectionReport, XhttpH2ConnectionError, timeout, Duration};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, Weak};
use tokio::sync::Notify;

static NEXT: AtomicU64 = AtomicU64::new(1);
static REGISTERED: OnceLock<Mutex<Vec<Weak<ControlGate>>>> = OnceLock::new();
const MAX_GATES: usize = 8;
const MAX_REQUESTS: usize = 4;

#[derive(Clone, Copy, Debug)]
pub enum Action {
    ResetB,
    GoAway,
    Release,
}
#[derive(Clone, Copy, Debug)]
pub struct RequestFact {
    pub connection: u64,
    pub stream: u32,
    pub label: u8,
}
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub connections: u64,
    pub requests: Vec<RequestFact>,
    pub actions_applied: u64,
    pub reset_stream: Option<u32>,
    pub graceful_called: bool,
    pub invalid: bool,
    pub script_owners_returning: u64,
}
struct State {
    snapshot: Snapshot,
    command: Option<Action>,
}
pub struct ControlGate {
    path: String,
    state: Mutex<State>,
    changed: Notify,
}
impl ControlGate {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn register() -> io::Result<Arc<Self>> {
        let gate = Arc::new(Self {
            path: format!("/obs42-{}/", NEXT.fetch_add(1, Ordering::Relaxed)),
            state: Mutex::new(State {
                snapshot: Snapshot::default(),
                command: None,
            }),
            changed: Notify::new(),
        });
        let mut registry = REGISTERED.get_or_init(Mutex::default).lock().unwrap();
        registry.retain(|entry| entry.strong_count() != 0);
        if registry.len() == MAX_GATES {
            return Err(io::Error::other("obs42 fixture registry capacity"));
        }
        registry.push(Arc::downgrade(&gate));
        Ok(gate)
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn snapshot(&self) -> Snapshot {
        self.state.lock().unwrap().snapshot.clone()
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn command(&self, action: Action) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.command.is_some() {
            state.snapshot.invalid = true;
            return Err(io::Error::other("obs42 overlapping command"));
        }
        state.command = Some(action);
        drop(state);
        self.changed.notify_waiters();
        Ok(())
    }
    async fn next(&self, connection: u64) -> Action {
        if connection != 1 {
            return std::future::pending().await;
        }
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(action) = self.state.lock().unwrap().command.take() {
                return action;
            }
            changed.await;
        }
    }
    fn bad(&self) {
        self.state.lock().unwrap().snapshot.invalid = true;
    }
    pub(super) async fn serve<IO, F>(
        &self,
        mut connection: h2::server::Connection<IO, Bytes>,
        first_settings: oneshot::Receiver<()>,
        policy: XhttpH2ConnectionPolicy,
        cancelled: F,
    ) -> Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = ()>,
    {
        struct Returning<'a>(&'a ControlGate);
        impl Drop for Returning<'_> {
            fn drop(&mut self) {
                self.0
                    .state
                    .lock()
                    .unwrap()
                    .snapshot
                    .script_owners_returning += 1;
            }
        }
        let number = {
            let mut s = self.state.lock().unwrap();
            s.snapshot.connections += 1;
            if s.snapshot.connections > 2 {
                s.snapshot.invalid = true;
            }
            s.snapshot.connections
        };
        let _returning = Returning(self);
        let mut held: [Option<h2::SendStream<Bytes>>; 2] = [None, None];
        let mut report = XhttpH2ConnectionReport::default();
        tokio::pin!(cancelled);
        let first_settings = timeout(policy.first_settings_timeout(), first_settings);
        tokio::pin!(first_settings);
        let mut first_pending = true;
        let mut draining = false;
        let drain = tokio::time::sleep(Duration::from_mins(3));
        tokio::pin!(drain);
        loop {
            tokio::select! {
                biased;
                ()=&mut cancelled, if !draining => {
                    for stream in &mut held { if let Some(mut stream)=stream.take(){let _=stream.send_data(Bytes::new(),true);report.completed_requests+=1;} }
                    report.graceful_shutdowns+=1;connection.graceful_shutdown(); draining=true;
                    drain.as_mut().reset(tokio::time::Instant::now()+policy.shutdown_timeout());
                },
                ()=&mut drain, if draining => {
                    self.bad(); report.drain_timeouts+=1;
                    report.last_shutdown_failure=Some("obs42 fixture original shutdown deadline".into());
                    return Ok(report);
                },
                first=&mut first_settings, if first_pending => {
                    first_pending=false;
                    if !matches!(first,Ok(Ok(()))) { self.bad();return Err(XhttpH2ConnectionError::FirstSettingsTimedOut); }
                },
                action=self.next(number), if !draining => {
                    match action {
                        Action::ResetB=>{
                            if let Some(mut stream)=held[1].take(){
                                let id=stream.stream_id().as_u32();stream.send_reset(h2::Reason::CANCEL);
                                self.state.lock().unwrap().snapshot.reset_stream=Some(id);
                                report.completed_requests+=1;
                            }else{self.bad();}
                        },
                        Action::GoAway=>{report.graceful_shutdowns+=1;connection.graceful_shutdown();self.state.lock().unwrap().snapshot.graceful_called=true;},
                        Action::Release=>{
                            for (index,slot) in held.iter_mut().enumerate(){
                                if let Some(mut stream)=slot.take(){
                                    let bytes=if index==0 {Bytes::from_static(b"A-tail")}else{Bytes::from_static(b"B-tail")};
                                    if stream.send_data(bytes,true).is_err(){self.bad();}
                                    report.completed_requests+=1;
                                }
                            }
                        }
                    }
                    self.state.lock().unwrap().snapshot.actions_applied+=1;
                },
                accepted=connection.accept()=>match accepted {
                    Some(Ok((request,mut respond)))=>{
                        report.accepted_requests+=1;
                        let label=request.uri().path().strip_prefix(self.path.as_str()).and_then(|s|s.as_bytes().first()).copied().unwrap_or(0);
                        let fact=RequestFact{connection:number,stream:respond.stream_id().as_u32(),label};
                        {let mut state=self.state.lock().unwrap();if state.snapshot.requests.len()<MAX_REQUESTS{state.snapshot.requests.push(fact);}else{state.snapshot.invalid=true;}}
                        if !matches!(label,b'A'|b'B'|b'C') || !request.body().is_end_stream(){self.bad();respond.send_reset(h2::Reason::REFUSED_STREAM);report.completed_requests+=1;continue;}
                        let result=respond.send_response(http::Response::builder().status(200).body(()).expect("static response"),false);
                        let Ok(mut stream)=result else {self.bad();report.completed_requests+=1;continue;};
                        if label==b'C'{
                            if stream.send_data(Bytes::from_static(b"C-prefixC-tail"),true).is_err(){self.bad();}
                            report.completed_requests+=1;
                        }else{
                            let index=usize::from(label==b'B');
                            if number!=1 || held[index].is_some(){self.bad();stream.send_reset(h2::Reason::REFUSED_STREAM);report.completed_requests+=1;}
                            else{
                                let bytes=if label==b'A'{Bytes::from_static(b"A-prefix")}else{Bytes::from_static(b"B-prefix")};
                                if stream.send_data(bytes,false).is_err(){self.bad();}
                                held[index]=Some(stream);
                            }
                        }
                    },
                    Some(Err(source))=>return Err(XhttpH2ConnectionError::Connection{source,report:Box::new(report)}),
                    None=>return Ok(report),
                }
            }
        }
    }
}

pub(super) fn for_path(path: &str) -> Option<Arc<ControlGate>> {
    let registry = REGISTERED.get_or_init(Mutex::default).lock().unwrap();
    registry
        .iter()
        .filter_map(Weak::upgrade)
        .find(|gate| gate.path() == path)
}
