# gRPC configuration examples for Weneed Core

From the Rust workspace root, build `weneed-core` with `transport-grpc` and check both example configurations.

```powershell
cargo build -p weneed-runtime --bin weneed-core --features transport-grpc --locked --offline
$cli = './target/debug/weneed-core.exe'
$examples = './crates/weneed-runtime/examples/grpc'
& $cli --config "$examples/client.json" --check
& $cli --config "$examples/server.json" --check
```

Running `weneed-core` with no arguments prints usage and opens no listener. To run Core, supply a JSON configuration positionally or with `--config`, then press Enter to stop and join its owners.

Use `transport.type = "grpc"` and `transport.settings.serviceName` on Weneed Core VLESS outbounds and inbounds in Weneed native JSON (`general`, `inbound`, `outbound`, `route`). An outbound uses `transport.settings.multiMode: false` (default) for Tun or `true` for TunMulti. The server registers both configured method paths. Ordinary names produce `/service/Tun` and `/service/TunMulti`. The custom form `/service/Single|Batch`, supported for Xray interoperability, selects two explicit tunnel methods. Keep physical dial address (`server.address`), TLS `serverName`, HTTP/2 `authority`, method path, and tunneled business target distinct.

Strict response status is the default. For a known Gun-lite ordinary Tun peer, use the explicit Core policy flag `weneed-core --config config.json --tun-legacy-missing-status`. It only accepts a complete uncompressed message stream ending normally without final `grpc-status`. Reset, truncation, compression, malformed/nonzero/conflicting status, and prior errors still fail. TunMulti with this policy is rejected during prepare.

SOCKS upload EOF maps to request `END_STREAM`; a response can continue afterward. Final response trailers complete that RPC. A pooled HTTP/2 parent can remain reusable afterward, with separate lifecycle counters and a bounded idle retention; Core stop joins parent owners. RPC completion is not physical TCP/TLS closure.

The example supplies no operating-system DNS fallback. Add explicit Core `dns` resolvers (e.g. `hosts` or network resolvers) for domain resolution. TLS uses strict TLS1.3 with `h2` ALPN, an explicit client `security.settings.serverName`, optional replacement `security.settings.trust.caCertFiles`, and a static server certificate/key pair (`security.settings.certificates[].certFile` / `keyFile`). REALITY and VLESS Encryption/Vision use their existing explicit runtime dependencies and configuration contracts; no credential material is included here.

REALITY client dependencies use the production AWS-LC provider and strict public WebPKI roots by default. For a controlled local observation/fallback target, append `--reality-root CA.pem` to replace those verifier roots explicitly. That file is bounded to 1 MiB and 128 certificates; verification is always enabled. This root option concerns REALITY observation/fallback certificate verification. Ordinary gRPC/TLS replacement roots remain in the native `security.settings.trust.caCertFiles` configuration.

After joined shutdown the CLI prints a compact JSON `GRPC_CORE_STOP` receipt with pool/stream owners, observed status-zero and legacy counts, record failures/drops, and Core cleanup. Servers report actual parent/RPC identities, request END_STREAM, stopped read admission, queued response trailers, and final raw permit/task/IO gauges; multiple server inbounds retain their indices. Queued trailers mean successful local submission, not peer acknowledgement. Counts based on drained bounded records state that scope explicitly; the receipt never prints configuration or key material.

The Core control API can enumerate `grpc_session_ids()` and obtain `grpc_session_deadlines(id)` during parent connection or stream admission as well as after establishment. A handle's `set_read_deadline(Some(std::time::Instant::now() + duration))` and `set_write_deadline(...)` affect that RPC direction; passing `None` clears the local deadline. `cancel()` cancels that RPC. Neither setter changes the original establishment/RPC total deadline or the reusable parent. Local I/O timeout recovery requires continuing to own the I/O object; the Core frontend may end its session on an I/O error and does not replay business automatically. Finished sessions disappear from enumeration, and retained handles own no I/O or authentication material.

`request_stop_vless_inbound(index)` stops the native VLESS listener at its original configuration index and the sessions/parents it owns. Other listeners and Core DNS continue until their own stop or whole-Core shutdown. Repeated requests are idempotent; a false return means no running match. Use indexed server snapshots, actual port release, and the final indexed reports to verify completion. An intentional last-listener stop keeps the Core running; an unexpected listener exit remains a runtime failure.

Pool stream counts describe locally allocated H2 RPC owners, including h2's bounded pending-open queue; they do not claim that the peer has admitted HEADERS. Actual peer stream identities, PING ACKs, local trailer submission, flow-control admission, business write acceptance, and physical connection lifetime are reported as separate observations.
`weneed-core --config config.json --check` runs prepare, drops the prepared Core, and prints a compact `GRPC_CORE_PREPARED` receipt without starting listeners. Client record and server counters describe actual completed VLESS Encryption 1-RTT/0-RTT handshakes separately from TLS early data and successful business sessions; no private material is printed.

The examples in this directory use loopback and a public demonstration UUID. Start a local TCP application and run `weneed-core --config <path>` with `server.json` and `client.json` in separate terminals. Connect through SOCKS at 127.0.0.1:1080 to `grpc-demo.invalid:<application-port>`. The server routes that domain to the local application and rejects other destinations. Set the client's `transport.settings.multiMode` to `true` to select TunMulti with the same server. Use the default Strict policy for this pair. Use the explicit legacy flag only for an ordinary Tun peer known to omit status.

Ordinary TLS requires a verified TLS1.3 identity and selected `h2` ALPN. After the original REALITY authentication has succeeded, REALITY accepts either selected `h2` or no ALPN and then uses H2 prior knowledge; an explicitly different protocol is rejected. This shares the existing H2 REALITY policy and does not change certificate/proof verification, fallback, keys, short IDs, names, time checks or ML-DSA. H2 and RPC validation remain required after authentication. Observations distinguish a missing ALPN selection from unverified authentication and keep actual parent facts separate from per-RPC counts.
