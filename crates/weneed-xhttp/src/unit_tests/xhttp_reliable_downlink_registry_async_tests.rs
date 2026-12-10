// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};

use super::*;

const SESSION: &str = "async-upload";

#[derive(Default)]
struct ReadWake(AtomicUsize);

impl Wake for ReadWake {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn pending<F: Future>(future: Pin<&mut F>) -> Arc<ReadWake> {
    let observed = Arc::new(ReadWake::default());
    let waker = Waker::from(Arc::clone(&observed));
    assert!(future.poll(&mut Context::from_waker(&waker)).is_pending());
    observed
}

struct Fixture {
    registry: RealityH2ReliableDownlinkRegistry,
    cancellation: CancellationToken,
    session: Arc<RegistrySession>,
    application: XhttpH2ApplicationSession,
}

impl Fixture {
    fn new() -> Self {
        let cancellation = CancellationToken::new();
        let registry = RealityH2ReliableDownlinkRegistry::spawn(cancellation.clone()).unwrap();
        let session = registry.get_or_create(SESSION).unwrap();
        registry.ensure_server(SESSION, &session).unwrap();
        // Exercise the same ready/taken transitions as the HTTP handoff while
        // keeping these tests focused on the upload execution adapter.
        assert!(
            session
                .begin_application_attach(ReliableDownlinkRequest::InitialAttach {
                    fencing_offer: false,
                })
                .unwrap()
        );
        assert!(matches!(
            session.finish_pending_application_attach(true),
            FinishApplicationAttach::Ready
        ));
        let application = registry.take_application(SESSION).unwrap();
        Self {
            registry,
            cancellation,
            session,
            application,
        }
    }

    async fn finish(self) {
        let server = self.session.server().unwrap();
        self.application.downlink().abort_application();
        drop(self.application);
        self.registry.close_all();
        self.cancellation.cancel();
        tokio::time::timeout(Duration::from_secs(1), server.wait_terminated())
            .await
            .unwrap();
        assert_eq!(self.registry.session_count(), 0);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unresolved_async_upload_wakes_for_packet_and_has_one_reader() {
    let mut fixture = Fixture::new();
    let mut output = [0; 6];
    let mut read = Box::pin(fixture.application.read_packet_async(&mut output));
    let wake = pending(read.as_mut());
    assert!(matches!(
        fixture.registry.take_application(SESSION),
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationAlreadyTaken)
    ));
    fixture.session.admit_packet(0, b"packet".to_vec(), None).unwrap();
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert_eq!(read.await.unwrap(), 6);
    assert_eq!(&output, b"packet");
    assert!(
        fixture
            .session
            .lock_transition()
            .upload
            .packet_reader
            .is_none()
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "current_thread")]
async fn unresolved_async_upload_wakes_on_close_with_sticky_eof() {
    let mut fixture = Fixture::new();
    let mut output = [0; 1];
    let mut read = Box::pin(fixture.application.read_packet_async(&mut output));
    let wake = pending(read.as_mut());
    fixture.session.close_application();
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert_eq!(read.await.unwrap(), 0);
    assert_eq!(
        fixture
            .application
            .read_packet_async(&mut output)
            .await
            .unwrap(),
        0
    );
    assert!(matches!(
        fixture.session.admit_packet(0, b"late".to_vec(), None),
        Err(RealityH2ReliableDownlinkRegistryError::ApplicationClosed)
    ));
    fixture.finish().await;
}

#[tokio::test(flavor = "current_thread")]
async fn unresolved_async_upload_wakes_for_cancellation_and_keeps_the_error() {
    let mut fixture = Fixture::new();
    let mut output = [0; 1];
    let mut read = Box::pin(fixture.application.read_packet_async(&mut output));
    let wake = pending(read.as_mut());
    fixture.cancellation.cancel();
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert_eq!(
        read.await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    fixture.session.close_application();
    assert_eq!(
        fixture
            .application
            .read_packet_async(&mut output)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::ConnectionAborted
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "current_thread")]
async fn async_upload_rejects_stream_source_without_consuming_or_falling_back() {
    let mut fixture = Fixture::new();
    let mut output = [0; 6];
    let mut read = Box::pin(fixture.application.read_packet_async(&mut output));
    let wake = pending(read.as_mut());
    fixture
        .session
        .select_stream(LegacyUploadReader::from_test_bytes(Bytes::from_static(
            b"stream",
        )))
        .unwrap();
    assert!(wake.0.load(Ordering::SeqCst) > 0);
    assert_eq!(read.await.unwrap_err().kind(), io::ErrorKind::Unsupported);
    assert_eq!(output, [0; 6]);
    // A subsequent sync call cannot turn this explicit terminal rejection
    // into an implicit fallback on the same application owner.
    assert_eq!(
        fixture.application.read(&mut output).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    fixture.finish().await;
}

#[tokio::test(flavor = "current_thread")]
async fn cancelled_async_reads_keep_unresolved_and_selected_reader_ownership() {
    let mut fixture = Fixture::new();
    let mut output = [0; 5];
    let mut unresolved = Box::pin(fixture.application.read_packet_async(&mut output));
    pending(unresolved.as_mut());
    drop(unresolved);
    assert!(
        fixture
            .session
            .lock_transition()
            .upload
            .packet_reader
            .is_some()
    );

    fixture.session.admit_packet(1, b"next".to_vec(), None).unwrap();
    let mut selected = Box::pin(fixture.application.read_packet_async(&mut output));
    pending(selected.as_mut());
    assert!(
        fixture
            .session
            .lock_transition()
            .upload
            .packet_reader
            .is_none()
    );
    drop(selected);
    fixture.session.admit_packet(0, b"first".to_vec(), None).unwrap();
    assert_eq!(
        fixture
            .application
            .read_packet_async(&mut output)
            .await
            .unwrap(),
        5
    );
    assert_eq!(&output, b"first");
    let mut suffix = [0; 4];
    assert_eq!(
        fixture
            .application
            .read_packet_async(&mut suffix)
            .await
            .unwrap(),
        4
    );
    assert_eq!(&suffix, b"next");
    fixture.finish().await;
}

#[tokio::test(flavor = "current_thread")]
async fn dropping_async_application_cannot_close_a_replacement_generation() {
    let Fixture {
        registry,
        cancellation,
        session,
        mut application,
    } = Fixture::new();
    let old_server = session.server().unwrap();
    let mut output = [0; 3];
    let mut read = Box::pin(application.read_packet_async(&mut output));
    pending(read.as_mut());
    drop(read);
    let removed = registry.remove(SESSION).unwrap();
    assert!(Arc::ptr_eq(&removed, &session));
    let replacement = registry.get_or_create(SESSION).unwrap();
    replacement.admit_packet(0, b"new".to_vec(), None).unwrap();
    drop(application);
    tokio::time::timeout(Duration::from_secs(1), old_server.wait_terminated())
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        &registry.lookup(SESSION).unwrap(),
        &replacement
    ));
    let mut replacement_reader = replacement.claim_legacy_application().unwrap();
    assert_eq!(
        replacement_reader
            .read_packet_async(&mut output)
            .await
            .unwrap(),
        3
    );
    assert_eq!(&output, b"new");
    replacement.close_application();
    drop(replacement_reader);
    registry.close_all();
    cancellation.cancel();
    assert_eq!(registry.session_count(), 0);
}
