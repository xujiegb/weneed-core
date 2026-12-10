// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! The POST status belongs to the stream-up session. Its response can arrive
//! after the independent GET has delivered the VLESS response and data.

use std::error::Error;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use weneed_reality_server_flight::CancellationToken;

use super::commands_streaming::StreamingUploadCompletion;
use super::driver_loop::release_observed_receive_credit;
use super::receipts_registry::ParentCancellation;
use super::streaming_execution::{forward_streaming_upload, wait_request_cancelled};
use super::{H2RequestCancellation, H2StreamingOpenError, response_complete60};

#[derive(Clone, Debug)]
pub enum H2StreamUpPostError {
    Status(u16),
    Open(H2StreamingOpenError),
    Wire {
        phase: &'static str,
        source: Arc<h2::Error>,
    },
}

impl fmt::Display for H2StreamUpPostError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(code) => write!(output, "XHTTP stream-up POST returned HTTP {code}"),
            Self::Open(error) => write!(output, "XHTTP stream-up POST could not open: {error:?}"),
            Self::Wire { phase, source } => {
                write!(output, "XHTTP stream-up POST {phase}: {source}")
            }
        }
    }
}

impl Error for H2StreamUpPostError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Wire { source, .. } => Some(source.as_ref()),
            Self::Status(_) | Self::Open(_) => None,
        }
    }
}

#[cfg(test)]
#[test]
fn post_status_stays_a_relay_failure_when_the_caller_stops() {
    use crate::{SocksRelayDirection, SocksRelayOperation, SocksSessionError};

    let caller = CancellationToken::new();
    let post = H2StreamUpPost::default();
    post.fail(H2StreamUpPostError::Status(503));
    let error = post.check().unwrap_err();
    caller.cancel();
    assert!(matches!(
        error.get_ref().unwrap().downcast_ref::<H2StreamUpPostError>(),
        Some(H2StreamUpPostError::Status(503))
    ));
    assert_eq!(
        crate::socks_session::classify_h2_read_error_for_test(
            SocksRelayDirection::Downlink,
            &error,
            &caller,
        ),
        Err(SocksSessionError::RelayIo {
            direction: SocksRelayDirection::Downlink,
            operation: SocksRelayOperation::Read,
            kind: io::ErrorKind::ConnectionRefused,
        })
    );
}

#[derive(Default)]
pub struct H2StreamUpPost {
    error: OnceLock<H2StreamUpPostError>,
    failed: CancellationToken,
    retired: CancellationToken,
    witness: OnceLock<response_complete60::Witness>,
    accepted_200: AtomicBool,
    peer_finished: CancellationToken,
}

impl H2StreamUpPost {
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    pub fn check(&self) -> io::Result<()> {
        self.error.get().map_or(Ok(()), |error| {
            let kind = match error {
                H2StreamUpPostError::Status(_) => io::ErrorKind::ConnectionRefused,
                H2StreamUpPostError::Open(H2StreamingOpenError::Cancelled) => {
                    io::ErrorKind::Interrupted
                }
                H2StreamUpPostError::Open(H2StreamingOpenError::TimedOut) => {
                    io::ErrorKind::TimedOut
                }
                H2StreamUpPostError::Open(_) | H2StreamUpPostError::Wire { .. } => {
                    io::ErrorKind::ConnectionAborted
                }
            };
            Err(io::Error::new(kind, error.clone()))
        })
    }

    pub const fn failure_signal(&self) -> &CancellationToken {
        &self.failed
    }

    pub fn retire(&self) {
        self.retired.cancel();
    }

    pub(super) fn peer_finished(&self) -> bool {
        self.peer_finished.is_cancelled()
    }

    pub(super) async fn upload_stopped(&self) {
        tokio::select! {
            () = self.failed.cancelled() => {}
            () = self.peer_finished.cancelled() => {}
        }
    }

    fn fail(&self, error: H2StreamUpPostError) {
        if self.error.set(error).is_ok() {
            self.failed.cancel();
            crate::h2_diag_observe::note_lifecycle_event("stream_up:post_failure", || {
                let Some(err) = self.error.get() else {
                    return String::from("published POST failure unavailable");
                };
                match err {
                    H2StreamUpPostError::Status(status) => format!("status={status}"),
                    H2StreamUpPostError::Open(kind) => format!("open_error={kind:?}"),
                    H2StreamUpPostError::Wire { phase, source } => format!(
                        "phase={phase};reason={:?};remote={};reset={};goaway={};io_kind={:?};raw={:?}",
                        source.reason(),
                        source.is_remote(),
                        source.is_reset(),
                        source.is_go_away(),
                        source.get_io().map(io::Error::kind),
                        source.get_io().and_then(io::Error::raw_os_error),
                    ),
                }
            });
        }
    }

    pub(super) fn open_failed(&self, error: H2StreamingOpenError) {
        if error != H2StreamingOpenError::Cancelled {
            self.fail(H2StreamUpPostError::Open(error));
        }
    }

    pub(super) fn wire_failed(&self, phase: &'static str, error: h2::Error) -> bool {
        if self.accepted_200.load(Ordering::Acquire)
            && self
                .witness
                .get()
                .is_some_and(|witness| witness.completed_empty_post_before_no_error(&error))
        {
            if !self.peer_finished() {
                self.peer_finished.cancel();
                crate::h2_diag_observe::note_lifecycle_event(
                    "stream_up:post_completed_no_error",
                    || format!("phase={phase};status=200;remote_reset=NO_ERROR"),
                );
            }
            return false;
        }
        if phase == "response body"
            && self
                .witness
                .get()
                .is_some_and(|witness| witness.preserve_completed_response(&error))
        {
            return false;
        }
        let retire = error.is_io() || error.is_go_away();
        self.fail(H2StreamUpPostError::Wire {
            phase,
            source: Arc::new(error),
        });
        retire
    }
}

pub(super) async fn run_opened(
    post: Arc<H2StreamUpPost>,
    response: h2::client::ResponseFuture,
    send_stream: h2::SendStream<bytes::Bytes>,
    completion: StreamingUploadCompletion,
    parent: ParentCancellation,
) -> bool {
    if let Some(witness) = completion.response_witness {
        let _ = post.witness.set(witness);
    }
    let upload = forward_streaming_upload(
        send_stream,
        completion.body,
        completion.aborted,
        parent.clone(),
        completion.request_cancellation.clone(),
        Some(Arc::clone(&post)),
        #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
        completion.complete63,
    );
    let (post_retire, upload_retire) = tokio::join!(
        biased;
        watch_post(
            &post,
            response,
            &parent,
            &completion.request_cancellation,
        ),
        upload,
    );
    post_retire || upload_retire
}

async fn watch_post(
    post: &H2StreamUpPost,
    response: h2::client::ResponseFuture,
    parent: &ParentCancellation,
    request: &H2RequestCancellation,
) -> bool {
    let receive = async {
        let response = match response.await {
            Ok(response) => response,
            Err(error) => return post.wire_failed("response headers", error),
        };
        let status = response.status().as_u16();
        let mut body = response.into_body();
        let witness = post.witness.get();
        if let Some(witness) = witness {
            witness.headers_accepted(body.stream_id().as_u32());
        }
        crate::h2_diag_observe::note_lifecycle_event("stream_up:post_status", || {
            format!("status={status};stream_id={}", body.stream_id().as_u32())
        });
        if status != 200 {
            post.fail(H2StreamUpPostError::Status(status));
            return false;
        }
        post.accepted_200.store(true, Ordering::Release);
        // POST body bytes are padding. Return H2 credit while keeping this
        // receive side open, including after the upload submits END_STREAM.
        while let Some(data) = body.data().await {
            let bytes = match data {
                Ok(bytes) => bytes,
                Err(error) => return post.wire_failed("response body", error),
            };
            if let Some(witness) = witness {
                witness.accepted_data(bytes.len());
            }
            if let Err(error) = release_observed_receive_credit(
                &mut body,
                bytes.len(),
                #[cfg(all(any(test, feature = "test-support"), feature = "experimental-h2-async"))]
                parent,
            ) {
                if let Some(witness) = witness {
                    witness.hard_failure();
                }
                return post.wire_failed("response flow control", error);
            }
        }
        false
    };
    tokio::select! {
        biased;
        () = parent.token.cancelled() => false,
        () = wait_request_cancelled(request.clone(), parent.policy) => false,
        () = post.retired.cancelled() => false,
        () = post.failed.cancelled() => false,
        retire = receive => retire,
    }
}
