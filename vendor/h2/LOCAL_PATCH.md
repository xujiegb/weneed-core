# Local h2 0.4.21 patch

Upstream: crates.io `h2` 0.4.21, archive SHA-256
`b634322c4924093fe6a6e05ecbe5717cd3c6014934455f4ae8e5cf14ba3264a8`.
The upstream license and source provenance are retained. The registry cache is
not edited. This directory is selected by the workspace's crates.io patch.

The client has an explicit `enable_peer_close_wait()` opt-in. Its default is
off. After an otherwise normal idle write shutdown, the opted-in connection
keeps its original codec and frame handlers alive until receive EOF or an
original error. It continues the existing control queues and flush obligations;
it does not silently discard a reply that can no longer be written. Non-normal
shutdown and callers that do not opt in retain the upstream path.

The runtime opts in only at its drained Native parent retirement notification.
It owns the existing three-second bound and abort/join fallback. TLS EOF and TCP
EOF are distinguished in the runtime's Native-only transport adapter, not by
weakening h2 or TLS error handling.

When upgrading to `h2` 0.4.21, `proto/streams/state.rs` preserves post-EOS error
delivery in `ensure_recv_open` and `send_error` across `Cause::ErrorAfterEndStream`
so callers still distinguish remote `NO_ERROR` (valid only with a proved DATA
EOS witness) from `CANCEL`, `GOAWAY`, or truncated EOF, while adapting the
lock-split `Streams::poll_complete` (`buffer_pending` / `reclaim_written_frame`)
and `poll_peer_read_close` (`ReceivedFrame::Refused`) paths cleanly.

This is an implementation under validation. Old failure receipts remain valid
historical failures; this note is not evidence that all acceptance gates passed.
