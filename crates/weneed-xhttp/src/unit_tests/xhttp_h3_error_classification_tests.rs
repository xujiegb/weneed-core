// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Exercise the actual request-error boundary without sockets or fabricated logs.

use std::{io, sync::Arc};

use weneed_h3_transport::{
    error::H3Error,
    h3::{
        error::Code,
        quic::{ConnectionErrorIncoming, StreamErrorIncoming},
    },
    quinn::{ConnectionError, TransportErrorCode},
};

use super::{
    H3RequestOperation, is_known_h3_end_code, is_request_local_transport_end, response_failure,
};

fn scope_request() -> http::Request<()> {
    http::Request::get("https://h3.test/api/close-scope")
        .header("x-xhttp-reliable-downlink", "1")
        .header("x-xhttp-reliable-downlink-close", "1")
        .body(())
        .unwrap()
}

fn scope_of(
    request: &http::Request<()>,
    operation: H3RequestOperation,
    phase: weneed_h3_transport::server::H3ResponseFinishPhase,
    error: &H3Error,
) -> super::H3RequestFailureScope {
    let plan = weneed_config_adapter::parse_xhttp_json(
        r#"{"mode":"packet-up","host":"h3.test","path":"/api/"}"#,
    )
    .unwrap();
    let (plan, _) =
        crate::xhttp_application_request::XhttpApplicationRequestPlan::from_config(&plan).unwrap();
    super::request_failure_scope(request, &plan, operation, phase, error)
}

#[test]
fn only_legal_close_completion_timeout_is_request_scoped() {
    use super::H3RequestFailureScope::{Connection, Request};
    use weneed_h3_transport::server::H3ResponseFinishPhase::WaitingForTransportCompletion;

    let classify = |request: &http::Request<()>| {
        scope_of(
            request,
            H3RequestOperation::ResponseFinish,
            WaitingForTransportCompletion,
            &H3Error::Timeout("server response finish"),
        )
    };
    assert_eq!(classify(&scope_request()), Request);
    // Close's existing contract ignores its ACK value. Do not accidentally
    // tighten that independent wire contract while narrowing failure scope.
    let mut ignored_ack = scope_request();
    ignored_ack.headers_mut().insert(
        "x-xhttp-reliable-downlink-ack",
        "not-an-offset".parse().unwrap(),
    );
    assert_eq!(classify(&ignored_ack), Request);

    let mut wrong_method = scope_request();
    *wrong_method.method_mut() = http::Method::POST;
    assert_eq!(classify(&wrong_method), Connection);
    for path in ["/api/close-scope/0", "/wrong/close-scope", "/api/"] {
        let mut request = scope_request();
        *request.uri_mut() = format!("https://h3.test{path}").parse().unwrap();
        assert_eq!(classify(&request), Connection, "{path}");
    }
    for (name, value) in [
        ("x-xhttp-reliable-downlink", "0"),
        ("x-xhttp-reliable-downlink-close", "0"),
        ("x-xhttp-reliable-downlink-ack-only", "1"),
        ("x-xhttp-reliable-downlink-attempt", "1"),
    ] {
        let mut request = scope_request();
        request.headers_mut().insert(name, value.parse().unwrap());
        assert_eq!(classify(&request), Connection, "{name}={value}");
    }
    for name in [
        "x-xhttp-reliable-downlink",
        "x-xhttp-reliable-downlink-close",
    ] {
        let mut request = scope_request();
        request.headers_mut().append(name, "1".parse().unwrap());
        assert_eq!(classify(&request), Connection, "duplicate {name}");
    }
    // Legal initial, resume and ACK-only requests retain their existing scope.
    for control in [
        None,
        Some("x-xhttp-reliable-downlink-ack"),
        Some("x-xhttp-reliable-downlink-ack-only"),
    ] {
        let mut request = scope_request();
        request
            .headers_mut()
            .remove("x-xhttp-reliable-downlink-close");
        if let Some(control) = control {
            request.headers_mut().insert(control, "1".parse().unwrap());
            request
                .headers_mut()
                .insert("x-xhttp-reliable-downlink-ack", "0".parse().unwrap());
        }
        assert_eq!(classify(&request), Connection, "{control:?}");
    }
}

#[test]
fn close_scope_preserves_other_phases_and_error_boundaries() {
    use super::H3RequestFailureScope::{Connection, Endpoint};
    use weneed_h3_transport::server::H3ResponseFinishPhase::{
        NotStarted, SubmittingFin, WaitingForTransportCompletion,
    };

    let request = scope_request();
    let timeout = H3Error::Timeout("server response finish");
    for (operation, phase) in [
        (H3RequestOperation::RequestBody, NotStarted),
        (H3RequestOperation::ResponseHeaders, NotStarted),
        (H3RequestOperation::ResponseData, NotStarted),
        (H3RequestOperation::ResponseFinish, SubmittingFin),
    ] {
        assert_eq!(scope_of(&request, operation, phase, &timeout), Connection);
    }
    for error in [
        H3Error::Timeout("another operation"),
        H3Error::Io(io::Error::other("socket failure")),
    ] {
        assert_eq!(
            scope_of(
                &request,
                H3RequestOperation::ResponseFinish,
                WaitingForTransportCompletion,
                &error
            ),
            Connection
        );
    }
    for error in [
        incoming(ConnectionErrorIncoming::InternalError(
            "backend invariant".to_owned(),
        )),
        incoming(ConnectionErrorIncoming::Undefined(Arc::new(
            io::Error::other("unknown backend"),
        ))),
    ] {
        assert_eq!(
            scope_of(
                &request,
                H3RequestOperation::ResponseFinish,
                WaitingForTransportCompletion,
                &error
            ),
            Endpoint
        );
    }
}

fn incoming(error: ConnectionErrorIncoming) -> H3Error {
    H3Error::H3SendCompletion(StreamErrorIncoming::ConnectionErrorIncoming {
        connection_error: error,
    })
}

#[test]
fn backend_internal_error_is_retained_at_response_boundary() {
    let failed = response_failure(
        H3RequestOperation::ResponseFinish,
        incoming(ConnectionErrorIncoming::InternalError(
            "backend invariant".to_owned(),
        )),
    )
    .expect_err("an internal backend error cannot become a successful request end");
    assert_eq!(failed.operation, H3RequestOperation::ResponseFinish);
    assert!(matches!(
        failed.error,
        H3Error::H3SendCompletion(StreamErrorIncoming::ConnectionErrorIncoming {
            connection_error: ConnectionErrorIncoming::InternalError(_),
        })
    ));
    // The same HTTP/3 error code explicitly received from a peer is a remote
    // connection termination, not evidence of a fault in our own HTTP stack.
    assert!(
        response_failure(
            H3RequestOperation::ResponseFinish,
            incoming(ConnectionErrorIncoming::ApplicationClose {
                error_code: Code::H3_INTERNAL_ERROR.value(),
            }),
        )
        .is_ok()
    );
}

#[test]
fn unknown_errors_do_not_inherit_quinn_termination_semantics() {
    let errors = [
        incoming(ConnectionErrorIncoming::Undefined(Arc::new(
            io::Error::other("unknown backend"),
        ))),
        incoming(ConnectionErrorIncoming::Undefined(Arc::new(
            ConnectionError::CidsExhausted,
        ))),
        incoming(ConnectionErrorIncoming::Undefined(Arc::new(
            ConnectionError::TransportError(TransportErrorCode::INTERNAL_ERROR.into()),
        ))),
        H3Error::H3SendCompletion(StreamErrorIncoming::Unknown(Box::new(io::Error::other(
            "unknown stream",
        )))),
        H3Error::Timeout("server response finish"),
    ];
    for error in errors {
        assert!(response_failure(H3RequestOperation::ResponseFinish, error).is_err());
    }
    assert!(!is_known_h3_end_code(Code::H3_INTERNAL_ERROR));
    assert!(!is_known_h3_end_code(Code::H3_CLOSED_CRITICAL_STREAM));
    assert!(!is_known_h3_end_code(Code::from(0x1234)));
}

#[test]
fn concrete_quinn_ends_and_remote_stream_cancel_remain_request_local() {
    for error in [
        ConnectionError::LocallyClosed,
        ConnectionError::Reset,
        ConnectionError::TimedOut,
        ConnectionError::TransportError(TransportErrorCode::FLOW_CONTROL_ERROR.into()),
    ] {
        assert!(is_request_local_transport_end(&H3Error::Connection(
            error.clone()
        )));
        assert!(
            response_failure(
                H3RequestOperation::ResponseFinish,
                incoming(ConnectionErrorIncoming::Undefined(Arc::new(error))),
            )
            .is_ok()
        );
    }
    assert!(
        response_failure(
            H3RequestOperation::ResponseStop,
            H3Error::H3SendCompletion(StreamErrorIncoming::StreamTerminated {
                error_code: Code::H3_REQUEST_CANCELLED.value(),
            }),
        )
        .is_ok()
    );
    assert!(is_known_h3_end_code(Code::H3_NO_ERROR));
    assert!(is_known_h3_end_code(Code::H3_FRAME_UNEXPECTED));
}
