// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

//! Minimal native response-body boundary; no framing, ACK or retry policy.
use http::HeaderMap;
use std::future::Future;
use std::io;

/// Readiness may fill the body's bounded storage but does not deliver to callers.
/// Each physical implementation retains its own framing, credit and drop rules.
pub trait NativeResponseBody: Send + 'static {
    fn finish_establishment(&mut self);
    fn ensure_read_ready(&mut self) -> impl Future<Output = io::Result<()>> + Send;
    /// # Errors
    ///
    /// Returns an `io::Error` if the underlying transport, framing, or I/O operation fails.
    fn consume_ready(&mut self, output: &mut [u8]) -> io::Result<Option<usize>>;
    fn read<'a>(
        &'a mut self,
        output: &'a mut [u8],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a;
}

/// HTTP headers are available; this does not assert complete body consumption.
pub struct NativeHttpResponse<B: NativeResponseBody> {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: B,
}
