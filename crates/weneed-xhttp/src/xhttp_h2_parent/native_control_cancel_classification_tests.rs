// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Real h2 wire-state boundaries for the router's finite-response classifier.
//! The Native cancellation path itself is covered by `native_cancelled_ack_tests`.
use super::*;
use crate::xhttp_h2_application_router::XhttpH2ApplicationRouterError as RouterError;
use crate::xhttp_reliable_downlink_registry::RealityH2ReliableDownlinkRegistryError as RegistryError;
use crate::xhttp_reliable_downlink_server::RealityH2ReliableDownlinkServerError as ServerError;
use std::task::{Context, Poll, Waker};
use weneed_transport_core::downlink::{
    RELIABLE_DOWNLINK_ACK_HEADER_NAME, RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
    RELIABLE_DOWNLINK_HEADER_NAME, RELIABLE_DOWNLINK_HEADER_VALUE,
};

const BOUND: Duration = Duration::from_secs(2);
type Accepted = (Request<h2::RecvStream>, h2::server::SendResponse<Bytes>);
type Command = (h2::Reason, oneshot::Sender<()>);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Case {
    RemoteCancel,
    RemoteCancelRegistry,
    RemoteOtherReset,
    LocalCancel,
    GoAwayCancel,
    OrdinaryEof,
    PendingBody,
    RemoteCancelGenericH2,
    RemoteCancelActor,
}
impl Case {
    fn expected(self) -> bool {
        matches!(self, Self::RemoteCancel | Self::RemoteCancelRegistry)
    }
    fn remote_reset(self) -> bool {
        matches!(
            self,
            Self::RemoteCancel
                | Self::RemoteCancelRegistry
                | Self::RemoteOtherReset
                | Self::RemoteCancelGenericH2
                | Self::RemoteCancelActor
        )
    }
}

#[derive(Debug)]
#[allow(
    dead_code,
    reason = "Capture a single body poll verbatim without draining data for diagnostics"
)]
enum Body {
    Pending,
    Eof,
    Data(usize),
    Error {
        remote: bool,
        reset: bool,
        go_away: bool,
        reason: Option<h2::Reason>,
        original: String,
    },
}
fn body_once(request: &mut Request<h2::RecvStream>) -> Body {
    match request
        .body_mut()
        .poll_data(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Pending => Body::Pending,
        Poll::Ready(None) => Body::Eof,
        Poll::Ready(Some(Ok(bytes))) => Body::Data(bytes.len()),
        Poll::Ready(Some(Err(error))) => Body::Error {
            remote: error.is_remote(),
            reset: error.is_reset(),
            go_away: error.is_go_away(),
            reason: error.reason(),
            original: format!("{error:?}"),
        },
    }
}
fn failure(value: impl std::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}
fn require(value: bool, message: &str) -> io::Result<()> {
    if value { Ok(()) } else { Err(failure(message)) }
}
fn control_request() -> Request<()> {
    Request::builder()
        .method(Method::GET)
        .uri("https://example.com/control")
        .header(
            RELIABLE_DOWNLINK_HEADER_NAME,
            RELIABLE_DOWNLINK_HEADER_VALUE,
        )
        .header(
            RELIABLE_DOWNLINK_ACK_ONLY_HEADER_NAME,
            RELIABLE_DOWNLINK_HEADER_VALUE,
        )
        .header(RELIABLE_DOWNLINK_ACK_HEADER_NAME, "0")
        .body(())
        .unwrap()
}
fn response() -> http::Response<()> {
    http::Response::builder().status(200).body(()).unwrap()
}
fn wrap(case: Case, error: h2::Error) -> RouterError {
    match case {
        Case::RemoteCancelRegistry => {
            RouterError::Registry(RegistryError::Server(ServerError::ControlResponse(error)))
        }
        Case::RemoteCancelGenericH2 => RouterError::Server(ServerError::H2(error)),
        Case::RemoteCancelActor => {
            drop(error);
            RouterError::Server(ServerError::ActorUnavailable)
        }
        _ => RouterError::Server(ServerError::ControlResponse(error)),
    }
}

async fn accepted(receiver: &mut mpsc::Receiver<Accepted>) -> io::Result<Accepted> {
    tokio::time::timeout(BOUND, receiver.recv())
        .await
        .map_err(failure)?
        .ok_or_else(|| failure("server request owner disappeared"))
}
async fn sibling(
    sender: &mut SendRequest<Bytes>,
    receiver: &mut mpsc::Receiver<Accepted>,
) -> io::Result<()> {
    std::future::poll_fn(|cx| sender.poll_ready(cx))
        .await
        .map_err(failure)?;
    let (response, upload) = sender
        .send_request(
            Request::builder()
                .method(Method::GET)
                .uri("https://example.com/sibling")
                .body(())
                .unwrap(),
            true,
        )
        .map_err(failure)?;
    let (mut request, mut respond) = accepted(receiver).await?;
    require(
        matches!(body_once(&mut request), Body::Eof),
        "ordinary sibling request EOS was not intact",
    )?;
    let mut body = respond
        .send_response(
            http::Response::builder().status(200).body(()).unwrap(),
            false,
        )
        .map_err(failure)?;
    body.send_data(Bytes::from_static(b"sibling"), true)
        .map_err(failure)?;
    drop((body, respond, request));
    let mut response = tokio::time::timeout(BOUND, response)
        .await
        .map_err(failure)?
        .map_err(failure)?;
    let bytes = tokio::time::timeout(BOUND, response.body_mut().data())
        .await
        .map_err(failure)?
        .ok_or_else(|| failure("sibling payload was absent"))?
        .map_err(failure)?;
    require(bytes.as_ref() == b"sibling", "sibling bytes changed")?;
    response
        .body_mut()
        .flow_control()
        .release_capacity(bytes.len())
        .map_err(failure)?;
    require(
        tokio::time::timeout(BOUND, response.body_mut().data())
            .await
            .map_err(failure)?
            .is_none(),
        "sibling EOS changed",
    )?;
    drop((response, upload));
    Ok(())
}

#[derive(Debug)]
struct Facts {
    case: Case,
    stream: u32,
    body: Body,
    classified: Option<u32>,
    preserved: bool,
    sibling: bool,
    error: String,
}

async fn receive_empty_eof(body: &mut h2::RecvStream) -> io::Result<()> {
    let first = tokio::time::timeout(BOUND, body.data())
        .await
        .map_err(failure)?;
    eprintln!("H2_CONTROL_FIN_FIRST {first:?}");
    if let Some(bytes) = first {
        require(
            bytes.map_err(failure)?.is_empty(),
            "unexpected cleanup payload",
        )?;
        require(
            tokio::time::timeout(BOUND, body.data())
                .await
                .map_err(failure)?
                .is_none(),
            "empty END_STREAM did not terminate the receive direction",
        )?;
    }
    Ok(())
}

async fn exercise_control(
    case: Case,
    sender: &mut SendRequest<Bytes>,
    incoming: &mut mpsc::Receiver<Accepted>,
    commands: &mpsc::Sender<Command>,
) -> io::Result<Facts> {
    std::future::poll_fn(|cx| sender.poll_ready(cx))
        .await
        .map_err(failure)?;
    let (client_response, mut upload) = sender
        .send_request(control_request(), case != Case::PendingBody)
        .map_err(failure)?;
    let mut client_response = Some(client_response);
    let (mut request, mut respond) = accepted(incoming).await?;
    let stream = respond.stream_id().as_u32();
    let mut first_response = None;
    let sibling_before_goaway = if case == Case::GoAwayCancel {
        sibling(sender, incoming).await?;
        true
    } else {
        false
    };

    apply_case_control(
        case,
        &mut upload,
        &mut respond,
        &mut first_response,
        commands,
    )
    .await?;

    let body = body_once(&mut request);
    let error = match respond.send_response(response(), true) {
        Err(error) => error,
        Ok(sent) => {
            drop(sent);
            return Err(failure("expected the actual response-send failure"));
        }
    };
    let original = wrap(case, error);
    let original_debug = format!("{original:?}");
    let result = original.classify_control_response_failure(&mut request);
    let classified = result.peer_cancelled_control_stream();
    let preserved = original_error_preserved(&result, &original_debug);
    let error = format!("{result:?}");
    if case == Case::PendingBody {
        finish_pending_control(
            &mut upload,
            &mut first_response,
            &mut request,
            &mut client_response,
        )
        .await?;
    }
    drop((first_response, request, respond, upload, client_response));
    let sibling_ok = if case == Case::GoAwayCancel {
        sibling_before_goaway
    } else {
        sibling(sender, incoming).await?;
        true
    };
    Ok(Facts {
        case,
        stream,
        body,
        classified,
        preserved,
        sibling: sibling_ok,
        error,
    })
}

async fn apply_case_control(
    case: Case,
    upload: &mut h2::SendStream<Bytes>,
    respond: &mut h2::server::SendResponse<Bytes>,
    first_response: &mut Option<h2::SendStream<Bytes>>,
    commands: &mpsc::Sender<Command>,
) -> io::Result<()> {
    if case.remote_reset() {
        upload.send_reset(if case == Case::RemoteOtherReset {
            h2::Reason::REFUSED_STREAM
        } else {
            h2::Reason::CANCEL
        });
        let _ = tokio::time::timeout(BOUND, std::future::poll_fn(|cx| respond.poll_reset(cx)))
            .await
            .map_err(failure)?
            .map_err(failure)?;
    } else {
        match case {
            Case::LocalCancel => respond.send_reset(h2::Reason::CANCEL),
            Case::GoAwayCancel => {
                let (ready, observed) = oneshot::channel();
                commands
                    .send((h2::Reason::CANCEL, ready))
                    .await
                    .map_err(failure)?;
                tokio::time::timeout(BOUND, observed)
                    .await
                    .map_err(failure)?
                    .map_err(failure)?;
            }
            Case::OrdinaryEof | Case::PendingBody => {
                *first_response = Some(
                    respond
                        .send_response(response(), case == Case::OrdinaryEof)
                        .map_err(failure)?,
                );
            }
            _ => unreachable!(),
        }
    }

    Ok(())
}

async fn finish_pending_control(
    upload: &mut h2::SendStream<Bytes>,
    first_response: &mut Option<h2::SendStream<Bytes>>,
    request: &mut Request<h2::RecvStream>,
    client_response: &mut Option<h2::client::ResponseFuture>,
) -> io::Result<()> {
    // Finish both still-open halves after the classification sample.
    // No body bytes were drained to manufacture reset evidence.
    upload.send_data(Bytes::new(), true).map_err(failure)?;
    first_response
        .as_mut()
        .unwrap()
        .send_data(Bytes::new(), true)
        .map_err(failure)?;
    receive_empty_eof(request.body_mut()).await?;
    let mut received = tokio::time::timeout(BOUND, client_response.take().unwrap())
        .await
        .map_err(failure)?
        .map_err(failure)?;
    receive_empty_eof(received.body_mut()).await?;
    Ok(())
}

// The h2 connection borrows the original transport. Its real codec shutdown
// closes the write direction; the owner remains available for the peer's final writes.
async fn drive_server(
    server_io: &mut tokio::io::DuplexStream,
    events: mpsc::Sender<Accepted>,
    mut control: mpsc::Receiver<Command>,
) -> io::Result<()> {
    let mut builder = h2::server::Builder::new();
    builder.max_concurrent_streams(2);
    let mut connection = builder
        .handshake::<_, Bytes>(server_io)
        .await
        .map_err(failure)?;
    let mut control_open = true;
    loop {
        tokio::select! {
            command = control.recv(), if control_open => match command {
                Some((reason, ready)) => { connection.abrupt_shutdown(reason); let _ = ready.send(()); }
                None => control_open = false,
            },
            next = connection.accept() => match next {
                Some(Ok(request)) => events.send(request).await.map_err(failure)?,
                Some(Err(error)) => return Err(failure(error)),
                None => return Ok::<_, io::Error>(()),
            }
        }
    }
}

async fn run(case: Case) {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (events, mut incoming) = mpsc::channel::<Accepted>(4);
    let (commands, control) = mpsc::channel::<Command>(2);
    let mut server = tokio::spawn(async move {
        let mut server_io = server_io;
        let result = drive_server(&mut server_io, events, control).await;
        (result, server_io)
    });
    let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let mut client = tokio::spawn(connection);

    let outcome = exercise_control(case, &mut sender, &mut incoming, &commands).await;

    let (ready, _) = oneshot::channel();
    let _ = commands.send((h2::Reason::NO_ERROR, ready)).await;
    drop(commands);
    drop(incoming);
    let (server_joined, server_io) = match tokio::time::timeout(BOUND, &mut server).await {
        Ok(Ok((result, server_io))) => (result, Some(server_io)),
        Ok(Err(error)) => (Err(failure(error)), None),
        Err(error) => {
            server.abort();
            let _ = server.await;
            (Err(failure(error)), None)
        }
    };
    drop(sender);
    let client_joined = match tokio::time::timeout(BOUND, &mut client).await {
        Ok(result) => result.map_err(failure),
        Err(error) => {
            client.abort();
            let _ = client.await;
            Err(failure(error))
        }
    };
    // Both original h2 drivers have now completed (or failed their original bound).
    // Releasing the server read direction earlier would manufacture BrokenPipe.
    drop(server_io);
    eprintln!(
        "H2_CONTROL_CANCEL_CLASSIFICATION facts={outcome:?} server={server_joined:?} client={client_joined:?}"
    );
    let facts = outcome.unwrap();
    server_joined.unwrap();
    match client_joined.unwrap() {
        Ok(()) => (),
        Err(error) => assert!(
            case == Case::GoAwayCancel
                && error.is_remote()
                && error.is_go_away()
                && error.reason() == Some(h2::Reason::CANCEL),
            "{error:?}"
        ),
    }
    assert_control_classification(case, &facts);
    eprintln!(
        "H2_CONTROL_CANCEL_RESULT case={case:?} classified={:?} original_preserved=true sibling_ok=true original_error={}",
        facts.classified, facts.error
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finite_control_classification_requires_remote_cancel_and_exact_error_origin() {
    for case in [
        Case::RemoteCancel,
        Case::RemoteCancelRegistry,
        Case::RemoteOtherReset,
        Case::LocalCancel,
        Case::GoAwayCancel,
        Case::OrdinaryEof,
        Case::PendingBody,
        Case::RemoteCancelGenericH2,
        Case::RemoteCancelActor,
    ] {
        run(case).await;
    }
}

fn assert_control_classification(case: Case, facts: &Facts) {
    assert_eq!(facts.case, case);
    assert_eq!(facts.classified, case.expected().then_some(facts.stream));
    assert!(facts.preserved && facts.sibling);
    match case {
        Case::OrdinaryEof => assert!(matches!(facts.body, Body::Eof)),
        Case::PendingBody => assert!(matches!(facts.body, Body::Pending)),
        Case::LocalCancel => assert!(
            matches!(facts.body, Body::Error { remote: false, reset: true, reason: Some(reason), .. } if reason == h2::Reason::CANCEL)
        ),
        Case::GoAwayCancel => assert!(
            matches!(facts.body, Body::Error { remote: false, reset: false, go_away: true, reason: Some(reason), .. } if reason == h2::Reason::CANCEL)
        ),
        Case::RemoteOtherReset => assert!(
            matches!(facts.body, Body::Error { remote: true, reset: true, reason: Some(reason), .. } if reason == h2::Reason::REFUSED_STREAM)
        ),
        _ => assert!(
            matches!(facts.body, Body::Error { remote: true, reset: true, reason: Some(reason), .. } if reason == h2::Reason::CANCEL)
        ),
    }
}

fn original_error_preserved(result: &RouterError, original_debug: &str) -> bool {
    match result {
        RouterError::PeerCancelledControlResponse {
            response, reset, ..
        } => {
            reset.is_remote()
                && reset.is_reset()
                && reset.reason() == Some(h2::Reason::CANCEL)
                && format!("{response:?}") == original_debug
        }
        _ => format!("{result:?}") == original_debug,
    }
}
