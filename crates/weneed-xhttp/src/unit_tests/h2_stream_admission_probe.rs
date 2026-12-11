// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Original server handshake/250 SETTINGS, one registered bounded transport fixture.
use super::{io, Arc, Bytes, XhttpH2ConnectionReport, RequestCompletion, AsyncRead, AsyncWrite, Future, oneshot, XhttpH2ConnectionPolicy, XhttpH2ConnectionError, timeout, TokioInstant};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, Weak};
use tokio::sync::Notify;
#[derive(Clone, Debug)]
pub struct RequestFact {
    pub connection: u64,
    pub stream: u32,
    pub label: String,
}
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub connections: u64,
    pub returning: u64,
    pub requests: Vec<RequestFact>,
    pub held: usize,
    pub peak_held: usize,
    pub releases: usize,
    pub dropped_unreleased: usize,
    pub invalid: bool,
}
#[derive(Clone, Copy)]
enum Command {
    One,
    All,
}
struct State {
    snapshot: Snapshot,
    command: Option<Command>,
}
pub struct Gate {
    path: String,
    state: Mutex<State>,
    changed: Notify,
}
static ALL: OnceLock<Mutex<Vec<Weak<Gate>>>> = OnceLock::new();
impl Gate {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn register() -> io::Result<Arc<Self>> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let gate = Arc::new(Self {
            path: format!(
                "/stream_admission-{}-{}/",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ),
            state: Mutex::new(State {
                snapshot: Snapshot::default(),
                command: None,
            }),
            changed: Notify::new(),
        });
        let mut all = ALL.get_or_init(Mutex::default).lock().unwrap();
        all.retain(|v| v.strong_count() != 0);
        if all.len() == 4 {
            return Err(io::Error::other("stream_admission fixture registry bound"));
        }
        all.push(Arc::downgrade(&gate));
        Ok(gate)
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn lookup(path: &str) -> Option<Arc<Self>> {
        ALL.get_or_init(Mutex::default)
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .find(|gate| path.starts_with(&gate.path))
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn snapshot(&self) -> Snapshot {
        self.state.lock().unwrap().snapshot.clone()
    }
    fn command(&self, command: Command) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.command.is_some() {
            state.snapshot.invalid = true;
            return Err(io::Error::other("overlapping stream_admission commands"));
        }
        state.command = Some(command);
        drop(state);
        self.changed.notify_waiters();
        Ok(())
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn release_one(&self) -> io::Result<()> {
        self.command(Command::One)
    }
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn release_all(&self) -> io::Result<()> {
        self.command(Command::All)
    }
    async fn next(&self, connection: u64) -> Command {
        if connection != 1 {
            return std::future::pending().await;
        }
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(command) = self.state.lock().unwrap().command.take() {
                return command;
            }
            changed.await;
        }
    }
    fn invalid(&self) {
        self.state.lock().unwrap().snapshot.invalid = true;
    }
    fn release(&self, stream: h2::SendStream<Bytes>, report: &mut XhttpH2ConnectionReport) {
        let mut stream = stream;
        if stream.send_data(Bytes::new(), true).is_err() {
            self.invalid();
        }
        report.record(RequestCompletion::Handled);
        let mut state = self.state.lock().unwrap();
        state.snapshot.held -= 1;
        state.snapshot.releases += 1;
    }
    pub(super) async fn serve<IO, F>(
        self: Arc<Self>,
        mut connection: h2::server::Connection<IO, Bytes>,
        first_settings: oneshot::Receiver<()>,
        policy: XhttpH2ConnectionPolicy,
        cancelled: F,
    ) -> Result<XhttpH2ConnectionReport, XhttpH2ConnectionError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        F: Future<Output = ()>,
    {
        struct Returning(Arc<Gate>, u64);
        impl Drop for Returning {
            fn drop(&mut self) {
                let mut state = self.0.state.lock().unwrap();
                if self.1 == 1 && state.snapshot.held != 0 {
                    let dropped = state.snapshot.held;
                    state.snapshot.dropped_unreleased += dropped;
                    state.snapshot.held = 0;
                    state.snapshot.invalid = true;
                }
                state.snapshot.returning += 1;
            }
        }
        assert_eq!(policy.max_concurrent_streams(), 250);
        let number = {
            let mut state = self.state.lock().unwrap();
            state.snapshot.connections += 1;
            if state.snapshot.connections > 2 {
                state.snapshot.invalid = true;
            }
            state.snapshot.connections
        };
        let _returning = Returning(self.clone(), number);
        let mut held: Vec<Option<h2::SendStream<Bytes>>> = Vec::new();
        let mut report = XhttpH2ConnectionReport::default();
        let mut first_pending = true;
        let mut stopping = false;
        let first = timeout(policy.first_settings_timeout(), first_settings);
        let drain = tokio::time::sleep(policy.shutdown_timeout());
        tokio::pin!(first, drain, cancelled);
        loop {
            tokio::select! {biased;
                ()=&mut cancelled,if !stopping=>{for stream in &mut held{if let Some(stream)=stream.take(){self.release(stream,&mut report);}}connection.graceful_shutdown();report.graceful_shutdowns+=1;stopping=true;drain.as_mut().reset(TokioInstant::now()+policy.shutdown_timeout());},
                ()=&mut drain,if stopping=>{self.invalid();report.drain_timeouts+=1;return Ok(report);},
                first=&mut first,if first_pending=>{first_pending=false;if !matches!(first,Ok(Ok(()))){self.invalid();return Err(XhttpH2ConnectionError::FirstSettingsTimedOut);}},
                command=self.next(number),if !stopping=>match command {
                    Command::One=>{if let Some(slot)=held.iter_mut().find(|slot|slot.is_some()){self.release(slot.take().unwrap(),&mut report);}else{self.invalid();}},
                    Command::All=>{for slot in &mut held{if let Some(stream)=slot.take(){self.release(stream,&mut report);}}},
                },
                accepted=connection.accept()=>match accepted {
                    Some(Ok((request,mut respond)))=>{
                        report.accepted_requests+=1;let label=request.uri().path().strip_prefix(self.path()).unwrap_or("").to_owned();
                        let short=label=="reserved-control";let fresh=label=="after-deadline";
                        let fact=RequestFact{connection:number,stream:respond.stream_id().as_u32(),label:label.clone()};
                        {let mut state=self.state.lock().unwrap();if state.snapshot.requests.len()==252{state.snapshot.invalid=true;}else{state.snapshot.requests.push(fact);}}
                        let valid_method = if short { request.method() == http::Method::HEAD } else { request.method() == http::Method::GET };
                        if !request.body().is_end_stream()||!valid_method||label=="cancelled"||label=="deadline" {self.invalid();respond.send_reset(h2::Reason::REFUSED_STREAM);report.record(RequestCompletion::Handled);continue;}
                        if short||fresh {
                            if (short&&number!=1)||(fresh&&number!=2){self.invalid();}
                            if respond.send_response(http::Response::builder().status(if short{204}else{200}).body(()).unwrap(),true).is_err(){self.invalid();}
                            report.record(RequestCompletion::Handled);continue;
                        }
                        if number!=1||held.iter().filter(|v|v.is_some()).count()==249 {self.invalid();respond.send_reset(h2::Reason::REFUSED_STREAM);report.record(RequestCompletion::Handled);continue;}
                        let stream=respond.send_response(http::Response::builder().status(200).body(()).unwrap(),false).map_err(|source|XhttpH2ConnectionError::Connection{source,report:Box::new(report.clone())})?;
                        if let Some(slot)=held.iter_mut().find(|slot|slot.is_none()){*slot=Some(stream);}else{held.push(Some(stream));}
                        let mut state=self.state.lock().unwrap();state.snapshot.held+=1;state.snapshot.peak_held=state.snapshot.peak_held.max(state.snapshot.held);
                    },
                    Some(Err(source))=>{self.invalid();return Err(XhttpH2ConnectionError::Connection{source,report:Box::new(report)});},
                    None=>{if held.iter().any(Option::is_some){self.invalid();}return Ok(report);},
                },
            }
        }
    }
}
