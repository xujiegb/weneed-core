// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Finite real authenticated H2 peer using original handshake/settings/owner.
//! Explicit registered transport fixture only; not VLESS/SOCKS/application success.
use super::{Instant, Arc, AsyncRead, io, AsyncWrite, Bytes, Future, oneshot, XhttpH2ConnectionPolicy, XhttpH2ConnectionReport, XhttpH2ConnectionError, JoinSet, timeout, TokioInstant, abort_request_tasks, drain_request_tasks, RequestCompletion};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, Weak};
use tokio::sync::Notify;
#[path = "h2_protocol_wire_probe.rs"]
mod wire;
pub(super) use wire::WireIo;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Status503,
    BadHeaders,
    BadBodyLength,
    GoodTrailers,
    BadTrailers,
    HeaderDeadline,
}
impl Kind {
    fn mutates(self) -> bool {
        matches!(self, Self::BadHeaders | Self::BadTrailers)
    }
}
#[derive(Clone, Debug)]
pub struct RequestFact {
    pub connection: u64,
    pub stream: u32,
    pub subject: bool,
    pub method: String,
}
#[derive(Clone, Debug)]
pub struct ResetFact {
    pub reason: Option<u32>,
    pub original_error: Option<String>,
    pub remote: Option<bool>,
    pub library: Option<bool>,
    pub io: Option<bool>,
}
fn reset_fact(result: Result<h2::Reason, h2::Error>) -> ResetFact {
    match result {
        Ok(reason) => ResetFact {
            reason: Some(reason.into()),
            original_error: None,
            remote: None,
            library: None,
            io: None,
        },
        Err(error) => ResetFact {
            reason: error.reason().map(u32::from),
            original_error: Some(format!("{error:?}").chars().take(512).collect()),
            remote: Some(error.is_remote()),
            library: Some(error.is_library()),
            io: Some(error.is_io()),
        },
    }
}
#[derive(Clone)]
pub struct JobFact {
    pub request: RequestFact,
    pub upload_bytes: usize,
    pub upload_error: Option<ResetFact>,
    pub reset: Option<ResetFact>,
    pub ended: Instant,
}

impl std::fmt::Debug for JobFact {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobFact")
            .field("request", &self.request)
            .field("upload_bytes", &self.upload_bytes)
            .field("upload_error", &self.upload_error)
            .field("reset", &self.reset)
            .field("ended", &self.ended)
            .finish()
    }
}
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub connections: u64,
    pub returning: u64,
    pub requests: Vec<RequestFact>,
    pub jobs: Vec<JobFact>,
    pub mutations: Vec<wire::Mutation>,
    pub released: bool,
    pub invalid: bool,
    pub error: Option<String>,
}
pub struct Gate {
    kind: Kind,
    path: String,
    state: Mutex<Snapshot>,
    changed: Notify,
}
static REGISTERED: OnceLock<Mutex<Vec<Weak<Gate>>>> = OnceLock::new();
impl Gate {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    ///
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn register(kind: Kind) -> io::Result<Arc<Self>> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let gate = Arc::new(Self {
            kind,
            path: format!(
                "/protocol_probe-{}-{}/",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ),
            state: Mutex::default(),
            changed: Notify::new(),
        });
        let mut all = REGISTERED.get_or_init(Mutex::default).lock().unwrap();
        all.retain(|entry| entry.strong_count() != 0);
        if all.len() == 8 {
            return Err(io::Error::other("protocol_probe gate population bound"));
        }
        all.push(Arc::downgrade(&gate));
        Ok(gate)
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn snapshot(&self) -> Snapshot {
        self.state.lock().unwrap().clone()
    }
    /// # Panics
    ///
    /// Panics if an internal test-support invariant or setup step fails.
    pub fn lookup(path: &str) -> Option<Arc<Self>> {
        REGISTERED
            .get_or_init(Mutex::default)
            .lock()
            .unwrap()
            .iter()
            .filter_map(Weak::upgrade)
            .find(|gate| path.starts_with(&gate.path))
    }
    /// # Panics
    ///
    /// Panics if an internal synchronization lock is poisoned.
    pub fn release(&self) {
        self.state.lock().unwrap().released = true;
        self.changed.notify_waiters();
    }
    async fn released(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.state.lock().unwrap().released {
                return;
            }
            changed.await;
        }
    }
    fn invalid(&self, what: &str) {
        let mut state = self.state.lock().unwrap();
        state.invalid = true;
        if state.error.is_none() {
            state.error = Some(what.chars().take(512).collect());
        }
    }
    fn mutation(&self, fact: wire::Mutation) {
        let mut state = self.state.lock().unwrap();
        if state.mutations.len() == 1 {
            state.invalid = true;
        } else {
            state.mutations.push(fact);
        }
    }
    fn request(&self, fact: RequestFact) {
        let mut state = self.state.lock().unwrap();
        if state.requests.len() == 2 {
            state.invalid = true;
        } else {
            state.requests.push(fact);
        }
    }
    fn job(&self, fact: JobFact) {
        let mut state = self.state.lock().unwrap();
        if state.jobs.len() == 2 {
            state.invalid = true;
        } else {
            state.jobs.push(fact);
        }
    }

    async fn collect_upload_marker(
        &self,
        request: &mut http::Request<h2::RecvStream>,
    ) -> Result<(usize, Option<ResetFact>), String> {
        let mut bytes = 0;
        while let Some(part) = request.body_mut().data().await {
            match part {
                Ok(part) => {
                    bytes += part.len();
                    request.body_mut().flow_control().release_capacity(part.len())
                        .map_err(|e| e.to_string())?;
                }
                Err(error) if matches!(self.kind, Kind::BadHeaders | Kind::BadTrailers | Kind::BadBodyLength) => {
                    return Ok((bytes, Some(reset_fact(Err(error)))));
                }
                Err(error) => return Err(error.to_string()),
            }
            if bytes != 0 {
                return Err("protocol_probe zero-upload marker fixture received application payload".to_owned());
            }
        }
        Ok((bytes, None))
    }

    async fn serve_request(
        self: Arc<Self>,
        fact: RequestFact,
        mut request: http::Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
    ) -> Result<JobFact, String> {
        if !fact.subject {
            let mut stream = respond
                .send_response(
                    http::Response::builder().status(200).body(()).unwrap(),
                    false,
                )
                .map_err(|e| e.to_string())?;
            stream
                .send_data(Bytes::from_static(b"sibling-ok"), true)
                .map_err(|e| e.to_string())?;
            return Ok(JobFact {
                request: fact,
                upload_bytes: 0,
                upload_error: None,
                reset: None,
                ended: Instant::now(),
            });
        }
        if self.kind == Kind::HeaderDeadline {
            let reset = std::future::poll_fn(|cx| respond.poll_reset(cx)).await;
            return Ok(JobFact {
                request: fact,
                upload_bytes: 0,
                upload_error: None,
                reset: Some(reset_fact(reset)),
                ended: Instant::now(),
            });
        }
        let mut response = http::Response::builder().status(if self.kind == Kind::Status503 {
            503
        } else {
            200
        });
        if self.kind == Kind::BadBodyLength {
            response = response.header(http::header::CONTENT_LENGTH, "3");
        }
        if self.kind == Kind::BadHeaders {
            // Original full static encodings: :status200, accept-encoding.
            // The guarded wire fault duplicates :status by changing byte2.
            response = response.header("accept-encoding", "gzip, deflate");
        }
        let ended = self.kind == Kind::Status503;
        let mut stream = respond
            .send_response(response.body(()).unwrap(), ended)
            .map_err(|e| e.to_string())?;
        let upload = self.collect_upload_marker(&mut request);
        let download = async {
            if ended {
                return Ok::<Option<ResetFact>, String>(None);
            }
            if self.kind == Kind::BadHeaders {
                return Ok(Some(reset_fact(
                    std::future::poll_fn(|cx| stream.poll_reset(cx)).await,
                )));
            }
            if matches!(self.kind, Kind::GoodTrailers | Kind::BadTrailers) {
                stream
                    .send_data(Bytes::from_static(b"prefix"), false)
                    .map_err(|e| e.to_string())?;
            }
            tokio::select! {biased;
                reset=std::future::poll_fn(|cx|stream.poll_reset(cx))=>return Ok(Some(reset_fact(reset))),
                ()=self.released()=>(),
            }
            match self.kind {
                Kind::BadBodyLength => stream
                    .send_data(Bytes::from_static(b"four"), false)
                    .map_err(|e| e.to_string())?,
                Kind::GoodTrailers => {
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert(
                        "x-c55-proof",
                        http::HeaderValue::from_static("actual-trailer"),
                    );
                    stream.send_trailers(trailers).map_err(|e| e.to_string())?;
                    return Ok(None);
                }
                Kind::BadTrailers => {
                    // Original literal indexed-name charset (4f 00), then
                    // full static encoding (90). Only the last byte changes.
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert("accept-charset", http::HeaderValue::from_static(""));
                    trailers.insert("accept-encoding", http::HeaderValue::from_static("gzip, deflate"));
                    stream.send_trailers(trailers).map_err(|e| e.to_string())?;
                }
                _ => return Err("unexpected protocol_probe script state".to_owned()),
            }
            Ok(Some(reset_fact(
                std::future::poll_fn(|cx| stream.poll_reset(cx)).await,
            )))
        };
        let (upload, reset) = tokio::join!(upload, download);
        let (upload_bytes, upload_error) = upload?;
        Ok(JobFact {
            request: fact,
            upload_bytes,
            upload_error,
            reset: reset?,
            ended: Instant::now(),
        })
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
        struct Returning(Arc<Gate>);
        impl Drop for Returning {
            fn drop(&mut self) {
                self.0.state.lock().unwrap().returning += 1;
            }
        }
        let number = {
            let mut state = self.state.lock().unwrap();
            state.connections += 1;
            if state.connections > 2 {
                state.invalid = true;
            }
            state.connections
        };
        let _returning = Returning(self.clone());
        let mut report = XhttpH2ConnectionReport::default();
        let mut tasks = JoinSet::new();
        let first = timeout(policy.first_settings_timeout(), first_settings);
        tokio::pin!(first, cancelled);
        let mut first_pending = true;
        let mut stopping = false;
        let drain = tokio::time::sleep(policy.shutdown_timeout());
        tokio::pin!(drain);
        loop {
            tokio::select! {biased;
                ()=&mut cancelled,if !stopping=>{connection.graceful_shutdown();report.graceful_shutdowns+=1;stopping=true;drain.as_mut().reset(TokioInstant::now()+policy.shutdown_timeout());},
                ()=&mut drain,if stopping=>{
                    report.drain_timeouts+=1;self.invalid("protocol_probe original shutdown deadline exhausted");
                    abort_request_tasks(&mut tasks,&mut report).await;
                    return Ok(report);
                },
                first=&mut first,if first_pending=>{first_pending=false;if !matches!(first,Ok(Ok(()))){drain_request_tasks(&mut tasks,&mut report,policy.shutdown_timeout()).await;return Err(XhttpH2ConnectionError::FirstSettingsTimedOut);}},
                joined=tasks.join_next(),if !tasks.is_empty()=>{
                    if let Some(joined)=joined {report.record_join(joined);}
                },
                request=connection.accept()=>match request {
                    Some(Ok((request,respond)))=>{
                        report.accepted_requests+=1;
                        let label=request.uri().path().strip_prefix(self.path()).unwrap_or("");
                        let subject=label=="subject";if !subject&&label!="sibling"{self.invalid("unregistered protocol_probe request label");}
                        let fact=RequestFact{connection:number,stream:respond.stream_id().as_u32(),subject,method:request.method().to_string()};
                        self.request(fact.clone());let gate=self.clone();
                        tasks.spawn(async move {match gate.clone().serve_request(fact,request,respond).await {
                            Ok(fact)=>{gate.job(fact);RequestCompletion::Handled},
                            Err(error)=>{gate.invalid(&error);RequestCompletion::RouteFailure(error)},
                        }});
                    },
                    Some(Err(source))=>{self.invalid("protocol_probe original H2 connection error");drain_request_tasks(&mut tasks,&mut report,policy.shutdown_timeout()).await;return Err(XhttpH2ConnectionError::Connection{source,report:Box::new(report)});},
                    None=>{
                        drain_request_tasks(&mut tasks,&mut report,policy.shutdown_timeout()).await;
                        return Ok(report);
                    },
                },
            }
        }
    }
}
