# Public Core WS example

From the product root, run the server and client in separate terminals:

```powershell
cargo run -p weneed-runtime --features transport-ws --example weneed-ws-core -- crates/weneed-runtime/examples/ws/server.json
cargo run -p weneed-runtime --features transport-ws --example weneed-ws-core -- crates/weneed-runtime/examples/ws/client.json
```

An HTTP target listening on loopback port 18682 can be accessed with
`curl.exe --socks5-hostname 127.0.0.1:18681 http://ws-example.test:18682/`.
The target domain is carried in VLESS and resolved by the server Core's configured
hosts entry. Press Enter in each Core terminal for owned shutdown and joins.
The example does not change the operating system proxy or DNS.

The runtime library requires `transport-ws`; native `transport.type: "ws"` configuration chooses
the existing shared asynchronous engine. No execution-mode override is needed.
Other transports retain their existing defaults. The physical proxy address (`server.address`),
HTTP Host (`transport.settings.host`), TLS `serverName` and final business destination have separate roles.

WSS selects `security.type: "tls"` and the native TLS certificate plans:
client `security.settings.serverName`, optional `security.settings.trust.caCertFiles`,
server `security.settings.certificates` with `certFile`/`keyFile`; ALPN defaults to `["http/1.1"]`.
VLESS Encryption uses the structured native `encryption`/`decryption` objects.
Vision on WS/WSS requires Encryption; Direct retains WS, outer TLS and required
XOR. See the integration plan for actual qualification evidence and limits.

`transport.settings.maxEarlyDataBytes` (e.g. `2048`) makes the complete first protocol write
eligible for WS early data in `Sec-WebSocket-Protocol` (or `earlyDataHeaderName`) when
it fits; a larger write is sent entirely in ordinary frames. `heartbeatIntervalSecs` configures
periodic WebSocket heartbeat frames. WS early data and
Encryption 0rtt are separate mechanisms. A WS Close ends the whole connection:
finish-upload is not an independent TCP upload EOF.
