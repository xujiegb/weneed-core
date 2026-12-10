// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Child of `vless_xhttp_async_client_tests.rs`, reusing its existing
//! `outbound`/`client_policy` fixture helpers and native-private items.
//! Four bounded cases, each using the existing REPEATS=3. No real sockets.
//! All observed errors come from real guarded operations/serialization.

use super::*;
use crate::h1_client_diagnostics::{
    H1ClientDiagnosticEvent, H1ClientDiagnosticRecord, H1ClientDiagnosticReport,
    H1ClientDiagnostics, H1EstablishmentFailure, H1EstablishmentStage,
};

const TRACE_CAPACITY: usize = 4;
const ENCODE_FAILURE: &str = "controlled native VLESS serializer write failure";

struct EstablishmentFixture {
    driver: VlessXhttpH1AsyncDriver,
    endpoint: VlessXhttpH1AsyncClientEndpoint,
    platform: PlatformNetwork,
    sink: Arc<H1ClientDiagnostics>,
    destination: RoutingDestination,
}

impl EstablishmentFixture {
    fn new() -> Self {
        // This endpoint address is never contacted: every tested production
        // begin exits before manager/physical work; the encoder case admits
        // only a lazy XMUX handle and writes solely to FailAfterWriter.
        let address = SocketAddr::from(([127, 0, 0, 1], 9));
        let sink = H1ClientDiagnostics::new(TRACE_CAPACITY).unwrap();
        let platform = PlatformNetwork::new(
            Arc::new(AllowAllSocketPolicy),
            PlatformNetworkCoverage::none().with(PlatformNetworkPurpose::FreedomTcp),
        )
        .with_h1_diagnostics(Arc::clone(&sink));
        let driver = VlessXhttpH1AsyncDriver::new(1).unwrap();
        let endpoint = VlessXhttpH1ClientEndpointPlan::from_outbound(
            &outbound(address),
            platform.clone(),
            client_policy(),
        )
        .unwrap()
        .spawn_async(&driver, address)
        .unwrap();
        Self {
            driver,
            endpoint,
            platform,
            sink,
            destination: RoutingDestination::new(
                Network::Tcp,
                Host::Ip(address.ip()),
                address.port(),
            ),
        }
    }

    fn finish(self) -> H1ClientDiagnosticReport {
        let Self {
            mut driver,
            endpoint,
            platform,
            sink,
            ..
        } = self;
        let endpoint_report = driver.block_on(endpoint.shutdown());
        drop(endpoint);
        let driver_report = driver.shutdown().unwrap();
        // Observations are inspected after both resource owners have joined.
        let report = sink.take_report();
        assert_eq!(endpoint_report.sessions_remaining, 0);
        assert_eq!(endpoint_report.connections_remaining, 0);
        assert_eq!(endpoint_report.requests_remaining, 0);
        assert_eq!(endpoint_report.close_errors, 0);
        assert_eq!(driver_report.snapshot.admissions, 0);
        assert_eq!(driver_report.snapshot.sessions, 0);
        assert_eq!(driver_report.snapshot.tasks, 0);
        assert_eq!(driver_report.snapshot.timer_subscriptions, 0);
        assert!(!driver_report.snapshot.timer_helper_alive);
        assert_eq!(driver_report.snapshot.cleanup_panics, 0);
        assert_eq!(driver_report.snapshot.cleanup_failures, 0);
        assert!(
            platform
                .experimental_native_h1_connect_snapshot()
                .roles
                .iter()
                .all(|role| role.started == 0 && role.active == 0)
        );
        report
    }
}

fn exact_failure<'a>(
    record: &'a H1ClientDiagnosticRecord,
    stage: H1EstablishmentStage,
    returned: VlessXhttpClientSessionError,
    core_session: usize,
    raw: &str,
    deadline: Instant,
) -> &'a H1EstablishmentFailure {
    let H1ClientDiagnosticEvent::EstablishmentFailure(failure) = &record.event else {
        panic!(
            "unexpected non-establishment observation: {:?}",
            record.event
        );
    };
    assert_eq!(failure.stage, stage);
    assert_eq!(failure.returned, returned);
    assert_eq!(failure.context.core_session, Some(core_session));
    assert!(!failure.context.protocol_session_omitted);
    assert_eq!(failure.cause_debug, raw);
    assert!(!failure.cause_truncated);
    assert_eq!(failure.state.deadline, deadline);
    assert!(!failure.state.deadline_expired);
    failure
}

fn exact_count(report: &H1ClientDiagnosticReport, expected: u64) {
    assert_eq!(report.capacity, TRACE_CAPACITY);
    assert_eq!(report.observed, expected);
    assert_eq!(report.dropped, 0);
    assert_eq!(u64::try_from(report.records.len()).unwrap(), expected);
    for (index, record) in report.records.iter().enumerate() {
        assert_eq!(record.sequence, u64::try_from(index).unwrap() + 1);
    }
}

#[test]
fn establish_diagnostic_wrong_runtime_is_original_internal() {
    for repeat in 0..REPEATS {
        let fixture = EstablishmentFixture::new();
        let mut other = VlessXhttpH1AsyncDriver::new(1).unwrap();
        let caller = CancellationToken::new();
        let deadline = Instant::now() + BUDGET;
        let core_session = 100 + repeat;
        let started = Instant::now();
        let (expected_raw, result) = other.block_on(async {
            // Read the actual guard's error, then invoke the real public-entry
            // implementation on the wrong runtime. No enum is fabricated.
            let raw = require_runtime(&fixture.endpoint.inner.driver.handle)
                .err()
                .unwrap();
            assert_eq!(raw.kind(), io::ErrorKind::InvalidInput);
            let result = fixture
                .endpoint
                .begin_with_qualification(
                    &fixture.destination,
                    deadline,
                    &caller,
                    None,
                    Some(core_session),
                )
                .await;
            (
                format!("{raw:?}"),
                result
                    .err()
                    .expect("wrong runtime unexpectedly opened a session"),
            )
        });
        let returned_at = Instant::now();
        let other_report = other.shutdown().unwrap();
        let report = fixture.finish();
        assert_eq!(other_report.snapshot.tasks, 0);
        assert_eq!(result, VlessXhttpClientSessionError::Internal);
        exact_count(&report, 1);
        let event = exact_failure(
            &report.records[0],
            H1EstablishmentStage::RequireRuntime,
            result,
            core_session,
            &expected_raw,
            deadline,
        );
        assert!(event.state.at >= started && event.state.at <= returned_at);
        assert_eq!(event.context.native_session, None);
        assert_eq!(event.context.protocol_session(), None);
        assert_eq!(event.state.admission_slots_available, 1);
        assert_eq!(event.state.endpoint_admissions, 0);
        assert!(!event.state.caller_cancelled);
        assert!(!event.state.endpoint_cancelled);
        assert!(!event.state.driver_cancelled);
    }
}

#[test]
fn establish_diagnostic_admission_no_permits_is_original_transport() {
    for repeat in 0..REPEATS {
        let fixture = EstablishmentFixture::new();
        let caller = CancellationToken::new();
        let held = Arc::clone(&fixture.endpoint.inner.driver.admission_slots)
            .try_acquire_owned()
            .unwrap();
        let deadline = Instant::now() + BUDGET;
        let core_session = 200 + repeat;
        let result = fixture
            .driver
            .block_on(fixture.endpoint.begin_with_qualification(
                &fixture.destination,
                deadline,
                &caller,
                None,
                Some(core_session),
            ))
            .err()
            .expect("occupied admission unexpectedly opened a session");
        drop(held);
        let report = fixture.finish();
        assert_eq!(result, VlessXhttpClientSessionError::Transport);
        exact_count(&report, 1);
        let event = exact_failure(
            &report.records[0],
            H1EstablishmentStage::AdmissionPermit,
            result,
            core_session,
            "NoPermits",
            deadline,
        );
        assert_eq!(event.context.native_session, None);
        assert_eq!(event.context.protocol_session(), None);
        assert_eq!(event.state.admission_slots_available, 0);
        assert_eq!(event.state.session_slots_available, 1);
        assert_eq!(event.state.endpoint_admissions, 0);
        assert!(!event.state.caller_cancelled);
        assert!(!event.state.endpoint_cancelled);
        assert!(!event.state.driver_cancelled);
    }
}

struct FailAfterWriter {
    remaining: usize,
    written: usize,
    failures: usize,
    reads: usize,
}

impl io::Read for FailAfterWriter {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        Ok(0)
    }
}

impl io::Write for FailAfterWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            self.failures += 1;
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, ENCODE_FAILURE));
        }
        let count = self.remaining.min(bytes.len());
        self.remaining -= count;
        self.written += count;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn establish_diagnostic_real_vless_partial_encode_is_original_vless() {
    for repeat in 0..REPEATS {
        let fixture = EstablishmentFixture::new();
        let caller = CancellationToken::new();
        let cancellation = XhttpRequestCancellation::from_tokens([caller.clone()]);
        let deadline = Instant::now() + BUDGET;
        let core_session = 300 + repeat;
        let mut random = SystemPacketRequestRandom::new();
        // Real lazy admission supplies the actual protocol ID without opening
        // a socket. Native IDs come from the same endpoint counter used by begin.
        let logical = fixture
            .driver
            .block_on(fixture.endpoint.inner.manager.admit_async(
                Arc::clone(&fixture.endpoint.inner.upload),
                &mut random,
                &cancellation,
            ))
            .unwrap();
        let protocol_id = logical.session_id().to_owned();
        let native_id = fixture
            .endpoint
            .inner
            .next_id
            .fetch_add(1, Ordering::AcqRel);
        let mut diagnostic = BeginDiagnostic::new(
            &fixture.endpoint.inner,
            Some(core_session),
            deadline,
            &caller,
        )
        .unwrap();
        diagnostic.context.bind_protocol(&protocol_id);
        diagnostic.context.native_session = Some(native_id);
        diagnostic.logical = Some(logical.cancellation());
        let destination = to_vless_destination(&fixture.destination).unwrap();
        let mut writer = FailAfterWriter {
            remaining: 7,
            written: 0,
            failures: 0,
            reads: 0,
        };
        let result = encode_native_vless_request(
            &fixture.endpoint.inner,
            Some(diagnostic.as_ref()),
            &mut writer,
            destination,
        )
        .err()
        .expect("partial VLESS writer unexpectedly succeeded");
        let written = writer.written;
        let failures = writer.failures;
        let reads = writer.reads;
        drop(diagnostic);
        drop(logical);
        let report = fixture.finish();
        assert_eq!(result, VlessXhttpClientSessionError::Vless);
        assert_eq!(written, 7, "must exercise a real partial header write");
        assert_eq!(failures, 1, "terminal request encoder must not retry");
        assert_eq!(
            reads, 0,
            "request encoding cannot be a response-read failure"
        );
        exact_count(&report, 1);
        // Derived Debug wrappers are an exact representation of the actual
        // serializer's VlessRuntimeError::Session(SessionError::Wire(WireError::Io)).
        let raw = format!(
            "Session(Wire(Io({:?})))",
            io::Error::new(io::ErrorKind::BrokenPipe, ENCODE_FAILURE)
        );
        let event = exact_failure(
            &report.records[0],
            H1EstablishmentStage::VlessRequestEncode,
            result,
            core_session,
            &raw,
            deadline,
        );
        assert_eq!(event.context.native_session, Some(native_id));
        assert_eq!(event.context.protocol_session(), Some(protocol_id.as_str()));
        assert_eq!(event.state.logical_cancelled, Some(false));
        assert!(!event.state.caller_cancelled);
        assert!(!event.state.endpoint_cancelled);
        assert!(!event.state.driver_cancelled);
    }
}

#[test]
fn establish_diagnostic_first_hard_failure_survives_later_caller_cancel() {
    for repeat in 0..REPEATS {
        let fixture = EstablishmentFixture::new();
        let caller = CancellationToken::new();
        let held = Arc::clone(&fixture.endpoint.inner.driver.admission_slots)
            .try_acquire_owned()
            .unwrap();
        let deadline = Instant::now() + BUDGET;
        let failed_core_session = 400 + 2 * repeat;
        let cancelled_core_session = failed_core_session + 1;
        let first = fixture
            .driver
            .block_on(fixture.endpoint.begin_with_qualification(
                &fixture.destination,
                deadline,
                &caller,
                None,
                Some(failed_core_session),
            ))
            .err()
            .expect("first admission unexpectedly succeeded");
        let cancel_at = Instant::now();
        caller.cancel();
        let second = fixture
            .driver
            .block_on(fixture.endpoint.begin_with_qualification(
                &fixture.destination,
                deadline,
                &caller,
                None,
                Some(cancelled_core_session),
            ))
            .err()
            .expect("cancelled sibling unexpectedly succeeded");
        drop(held);
        let report = fixture.finish();
        assert_eq!(first, VlessXhttpClientSessionError::Transport);
        assert_eq!(second, VlessXhttpClientSessionError::Cancelled);
        exact_count(&report, 2);
        let original = exact_failure(
            &report.records[0],
            H1EstablishmentStage::AdmissionPermit,
            first,
            failed_core_session,
            "NoPermits",
            deadline,
        );
        let cancelled = exact_failure(
            &report.records[1],
            H1EstablishmentStage::InitialLifetime,
            second,
            cancelled_core_session,
            "\"caller/endpoint/driver cancelled\"",
            deadline,
        );
        assert!(original.state.at <= cancel_at && cancelled.state.at >= cancel_at);
        assert!(!original.state.caller_cancelled);
        assert!(cancelled.state.caller_cancelled);
        assert!(!original.state.endpoint_cancelled && !cancelled.state.endpoint_cancelled);
        assert!(!original.state.driver_cancelled && !cancelled.state.driver_cancelled);
        assert_eq!(original.context.native_session, None);
        assert_eq!(cancelled.context.native_session, None);
    }
}
