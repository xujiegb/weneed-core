// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The logical XHTTP stream used by Core's shared VLESS application server.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

use crate::xhttp_h2_legacy::{
    LegacyDownlinkWriter, LegacySessionControl, XhttpH2LegacyApplication,
    XhttpH2LegacyApplicationUpload,
};
use crate::{XhttpH2ApplicationDownlink, XhttpH2ApplicationSession};

const CHUNK_BYTES: usize = 16 * 1024;
type Operation<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type UploadResult = (Upload, Vec<u8>, io::Result<usize>);
type DownlinkResult = (Option<Downlink>, io::Result<()>);

enum Upload {
    Reliable(XhttpH2ApplicationSession),
    Legacy(XhttpH2LegacyApplicationUpload),
    Duplex(tokio::io::ReadHalf<DuplexStream>, Option<SocketAddr>),
}

impl Upload {
    async fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Reliable(session) => session.read_packet_async(buffer).await,
            Self::Legacy(XhttpH2LegacyApplicationUpload::Direct(reader)) => {
                reader.read_async(buffer).await
            }
            Self::Legacy(XhttpH2LegacyApplicationUpload::Unified(reader)) => {
                reader.read_async(buffer, true).await
            }
            Self::Duplex(reader, _) => reader.read(buffer).await,
        }
    }

    fn first_data_peer(&self) -> Option<SocketAddr> {
        match self {
            Self::Reliable(session) => session.first_data_peer(),
            Self::Legacy(XhttpH2LegacyApplicationUpload::Direct(reader)) => reader.peer(),
            Self::Legacy(XhttpH2LegacyApplicationUpload::Unified(reader)) => reader.first_data_peer(),
            Self::Duplex(_, peer) => *peer,
        }
    }
}

enum Downlink {
    Reliable(XhttpH2ApplicationDownlink),
    Legacy(LegacyDownlinkWriter),
    Duplex(tokio::io::WriteHalf<DuplexStream>),
}

impl Downlink {
    async fn write(&mut self, bytes: Bytes) -> io::Result<()> {
        match self {
            Self::Reliable(writer) => writer.write(bytes).await.map_err(io::Error::other),
            Self::Legacy(writer) => writer.write_async(bytes).await,
            Self::Duplex(writer) => writer.write_all(&bytes).await,
        }
    }

    async fn finish(self) -> io::Result<()> {
        match self {
            Self::Reliable(writer) => writer.close_application().await.map_err(io::Error::other),
            // The existing body owner sends the terminal chunk or END_STREAM.
            Self::Legacy(writer) => {
                drop(writer);
                Ok(())
            }
            Self::Duplex(mut writer) => writer.shutdown().await,
        }
    }
}

pub struct XhttpStreamIo {
    upload: Option<Upload>,
    reading: Option<Operation<UploadResult>>,
    buffer: io::Cursor<Vec<u8>>,
    upload_eof: bool,
    downlink: Option<Downlink>,
    writing: Option<Operation<DownlinkResult>>,
    legacy: Option<LegacySessionControl>,
    first_upload_peer: Arc<OnceLock<Option<SocketAddr>>>,
}

impl XhttpStreamIo {
    #[must_use]
    pub fn duplex(stream: DuplexStream, peer: Option<SocketAddr>) -> Self {
        let (upload, downlink) = tokio::io::split(stream);
        Self::new(Upload::Duplex(upload, peer), Downlink::Duplex(downlink), None)
    }

    pub fn reliable(session: XhttpH2ApplicationSession) -> Self {
        let downlink = session.downlink();
        Self::new(
            Upload::Reliable(session),
            Downlink::Reliable(downlink),
            None,
        )
    }

    pub fn legacy(application: XhttpH2LegacyApplication) -> Self {
        let (upload, downlink, control) = application.into_duplex().into_parts();
        Self::new(
            Upload::Legacy(upload),
            Downlink::Legacy(downlink),
            Some(control),
        )
    }

    fn new(upload: Upload, downlink: Downlink, legacy: Option<LegacySessionControl>) -> Self {
        Self {
            upload: Some(upload),
            reading: None,
            buffer: io::Cursor::default(),
            upload_eof: false,
            downlink: Some(downlink),
            writing: None,
            legacy,
            first_upload_peer: Arc::default(),
        }
    }

    pub fn application_peer(&self) -> crate::raw_server_async_session::ApplicationPeer {
        crate::raw_server_async_session::ApplicationPeer::FirstUpload(Arc::clone(&self.first_upload_peer))
    }
}

impl AsyncRead for XhttpStreamIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 || self.upload_eof {
            return Poll::Ready(Ok(()));
        }
        if !self.buffer.has_remaining() {
            let this = &mut *self;
            if this.reading.is_none() {
                let Some(mut upload) = this.upload.take() else {
                    return Poll::Ready(Ok(()));
                };
                let mut buffer = std::mem::take(this.buffer.get_mut());
                buffer.resize(CHUNK_BYTES, 0);
                this.reading = Some(Box::pin(async move {
                    let result = upload.read(&mut buffer).await;
                    (upload, buffer, result)
                }));
            }
            let Some(read) = this.reading.as_mut() else {
                return Poll::Ready(Ok(()));
            };
            let (upload, mut buffer, result) = ready!(read.as_mut().poll(cx));
            this.reading = None;
            this.upload = Some(upload);
            let length = match result {
                Err(error)
                    if error.kind() == io::ErrorKind::ConnectionAborted
                        && this.downlink.is_none()
                        && this.writing.is_none()
                        && this
                            .legacy
                            .as_ref()
                            .is_some_and(LegacySessionControl::is_cancelled) =>
                {
                    // Finishing the ordinary split downlink retires its upload.
                    // An independent peer reset still reports its original error.
                    0
                }
                result => result?,
            };
            if length == 0 {
                this.upload_eof = true;
                return Poll::Ready(Ok(()));
            }
            this.first_upload_peer.get_or_init(|| {
                this.upload.as_ref().and_then(Upload::first_data_peer)
            });
            buffer.truncate(length);
            this.buffer = io::Cursor::new(buffer);
        }
        let count = output.remaining().min(self.buffer.remaining());
        if let Some(prefix) = self.buffer.chunk().get(..count) {
            output.put_slice(prefix);
            self.buffer.advance(count);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for XhttpStreamIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Some(mut downlink) = self.downlink.take() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        // Accept one bounded chunk. Flush waits for the original HTTP writer
        // or reliable actor, including when application code stops writing.
        let count = input.len().min(CHUNK_BYTES);
        let Some(prefix) = input.get(..count) else {
            self.downlink = Some(downlink);
            return Poll::Ready(Ok(0));
        };
        let bytes = Bytes::copy_from_slice(prefix);
        self.writing = Some(Box::pin(async move {
            let result = downlink.write(bytes).await;
            (Some(downlink), result)
        }));
        Poll::Ready(Ok(count))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(write) = self.writing.as_mut() {
            let (downlink, result) = ready!(write.as_mut().poll(cx));
            self.writing = None;
            self.downlink = downlink;
            return Poll::Ready(result);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if let Some(downlink) = self.downlink.take() {
            self.writing = Some(Box::pin(async move { (None, downlink.finish().await) }));
        }
        self.poll_flush(cx)
    }
}

impl Drop for XhttpStreamIo {
    fn drop(&mut self) {
        if let Some(control) = &self.legacy {
            control.cancel();
        }
    }
}
