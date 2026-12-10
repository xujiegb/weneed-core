// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Runs blocking XHTTP transport I/O for the asynchronous packet frontend.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{OwnedSemaphorePermit, mpsc, oneshot};
use tokio::task::JoinSet;

use crate::native_socks_relay::{
    SocksRelayContext, close_ready, relay_packet_directions_dyn,
    relay_streaming_directions_with_policy_dyn,
};
use crate::native_socks_transport::{
    CaptureNativeWrite, ExactAckObservation, NativeSocksRead, NativeSocksWrite,
    NativeStreamingWrite, PacketRelayReport, StreamingRelayReport,
};
use crate::socks_raw_async_session::{
    AsyncRawSocksSessionReport, AsyncRawSocksSessionTermination, XhttpTcpUploadReady,
};
use crate::tcp_dispatcher::EstablishedTcpAbortHandle;
use crate::{CancellationToken, SocksRelayDirection, SocksSessionError};

#[derive(Default)]
pub(crate) struct PacketRelayWorkers(Mutex<WorkerState>);

#[derive(Default)]
struct WorkerState {
    tasks: JoinSet<()>,
    panicked: bool,
}

impl PacketRelayWorkers {
    fn start<Q, A>(
        &self,
        permit: Arc<OwnedSemaphorePermit>,
        mut execute: impl FnMut(Q) -> io::Result<A> + Send + 'static,
    ) -> Worker<Q, A>
    where
        Q: Send + 'static,
        A: Send + 'static,
    {
        let (jobs, mut receiver) = mpsc::channel::<Job<Q, A>>(1);
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(result) = state.tasks.try_join_next() {
            state.panicked |= result.is_err();
        }
        state.tasks.spawn_blocking(move || {
            let _permit = permit;
            while let Some(job) = receiver.blocking_recv() {
                if !job.reply.is_closed() {
                    let _ = job.reply.send(execute(job.request));
                }
            }
        });
        Worker(jobs)
    }

    pub(crate) async fn finish(&self) -> bool {
        let mut state = {
            let mut state = self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *state)
        };
        while let Some(result) = state.tasks.join_next().await {
            state.panicked |= result.is_err();
        }
        !state.panicked
    }
}

struct Job<Q, A> {
    request: Q,
    reply: oneshot::Sender<io::Result<A>>,
}

struct Worker<Q, A>(mpsc::Sender<Job<Q, A>>);

impl<Q, A> Worker<Q, A> {
    async fn call(&self, request: Q) -> io::Result<A> {
        let (reply, completion) = oneshot::channel();
        self.0
            .send(Job { request, reply })
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
        completion
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?
    }
}

struct ReadWorker(Worker<usize, Vec<u8>>);

impl NativeSocksRead for ReadWorker {
    async fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let received = self.0.call(output.len()).await?;
        let Some(dest) = output.get_mut(..received.len()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "read worker returned more bytes than requested",
            ));
        };
        dest.copy_from_slice(&received);
        Ok(received.len())
    }
}

enum WriteOperation {
    Data(Vec<u8>),
    Finish,
}

struct WriteWorker {
    worker: Worker<WriteOperation, usize>,
    abort: Arc<EstablishedTcpAbortHandle>,
    finished: bool,
}

impl NativeSocksWrite for WriteWorker {
    fn session_id(&self) -> Option<&str> {
        None
    }

    async fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        self.worker.call(WriteOperation::Data(input.to_vec())).await
    }

    fn exact_ack_observation(&self) -> ExactAckObservation {
        ExactAckObservation::NotApplicable
    }

    async fn close_session(&mut self) -> io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        self.worker.call(WriteOperation::Finish).await.map(|_| ())
    }

    fn abort_session(&self) {
        self.abort.abort();
    }
}

impl NativeStreamingWrite for WriteWorker {
    type EndObservation = ();

    async fn finish_upload(&mut self) -> io::Result<()> {
        self.close_session().await
    }
}

struct AbortOnDrop {
    abort: Arc<EstablishedTcpAbortHandle>,
    stop: CancellationToken,
    completed: bool,
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        if !self.completed {
            self.stop.cancel();
            self.abort.abort();
        }
    }
}

pub(crate) struct PacketRelayContext<'a> {
    pub(crate) cancellation: &'a CancellationToken,
    pub(crate) poll: Duration,
    pub(crate) admitted_at: Instant,
}

pub(crate) async fn relay<I, J>(
    workers: &PacketRelayWorkers,
    ready: XhttpTcpUploadReady,
    client_reader: &mut I,
    client_writer: &mut J,
    ctx: PacketRelayContext<'_>,
    report: &mut AsyncRawSocksSessionReport,
) -> Result<AsyncRawSocksSessionTermination, SocksSessionError>
where
    I: AsyncRead + Send + Unpin,
    J: AsyncWrite + Send + Unpin,
{
    let PacketRelayContext {
        cancellation,
        poll,
        admitted_at,
    } = ctx;
    let (session, permit) = ready.into_parts();
    let (mut reader, mut writer, abort, initial) = session.into_parts();
    let packet = writer.closes_whole_session();
    let permit = Arc::new(permit);
    let mut guard = AbortOnDrop {
        abort: Arc::new(abort),
        stop: CancellationToken::new(),
        completed: false,
    };
    let read_stop = guard.stop.clone();
    let mut read = ReadWorker(workers.start(Arc::clone(&permit), move |length| {
        let mut bytes = vec![0; length];
        let count = retry_io(&read_stop, poll, || reader.read(&mut bytes))?;
        bytes.truncate(count);
        Ok(bytes)
    }));
    let write_stop = guard.stop.clone();
    let mut write = WriteWorker {
        worker: workers.start(permit, move |operation| match operation {
            WriteOperation::Data(bytes) => retry_io(&write_stop, poll, || writer.write(&bytes)),
            WriteOperation::Finish => writer.close_write().map(|()| 0),
        }),
        abort: Arc::clone(&guard.abort),
        finished: false,
    };
    let relay_ctx = SocksRelayContext {
        admitted_at,
        cancellation,
        observer: &(),
        policy: None,
    };
    let result = if packet {
        relay_packet_directions_dyn(
            client_reader,
            client_writer,
            &mut read,
            &mut write,
            &initial,
            relay_ctx,
            report,
        )
        .await
    } else {
        relay_streaming_directions_with_policy_dyn(
            client_reader,
            client_writer,
            &mut read,
            &mut write,
            &initial,
            relay_ctx,
            report,
        )
        .await
    };
    if result.is_err() || result == Ok(AsyncRawSocksSessionTermination::Cancelled) {
        return result;
    }
    let result = close_ready(&mut write, result, &(), report, admitted_at).await;
    guard.completed = result.is_ok();
    result
}

fn retry_io<T>(
    stop: &CancellationToken,
    poll: Duration,
    mut run: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    loop {
        if stop.is_cancelled() {
            return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
        }
        match run() {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                std::thread::sleep(poll);
            }
            result => return result,
        }
    }
}

impl CaptureNativeWrite<WriteWorker> for AsyncRawSocksSessionReport {
    fn capture_write(&mut self, _: &WriteWorker, _: Instant) -> Option<Instant> {
        None
    }
}

impl PacketRelayReport<WriteWorker> for AsyncRawSocksSessionReport {
    fn packet_closed(_: SocksRelayDirection) -> Self::End {
        Self::End::DirectionsClosed
    }
}

impl StreamingRelayReport<WriteWorker> for AsyncRawSocksSessionReport {
    fn upload_eof(&mut self, at: Instant, admitted_at: Instant) {
        self.upload_eof = Some(at.saturating_duration_since(admitted_at));
    }

    fn upload_finished(&mut self, (): (), _: Instant) {}

    fn streaming_closed() -> Self::End {
        Self::End::DirectionsClosed
    }
}
