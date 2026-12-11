# Shared raw IPv4 TCP and UDP packet adapter

This crate turns owned raw IPv4 packets into bounded Tokio duplex streams. It
does not create network devices, install drivers, configure addresses, or change
host routes. The runtime supplies a `PacketIo` implementation and consumes
`AcceptedTcpFlow` with its original source and destination addresses.

`spawn(backend, config)` transfers backend ownership, including on startup
failure. A backend is closed exactly once by an ownership guard on normal exit,
backend error, invalid startup, or actor panic. Methods are nonblocking;
`try_send` must return `WouldBlock` without consuming a packet. Successful send
must copy/commit all bytes before returning. Receive returns an owned `Vec<u8>`;
the actor drops it after the TCP stack consumes it. Host callbacks can implement
the same boundary. `MemoryPacketIo::pair` supplies bounded in-memory endpoints.

One actor exclusively owns the smoltcp interface, socket set and flow map. Each
flow has two fixed TCP buffers and a fixed Tokio duplex buffer in each direction.
The accepted channel, flow table, packet output queue, and per-iteration ingress
work have explicit limits. A pending reset retains its TCP socket until smoltcp
has actually placed the RST in the bounded packet output queue. MTU includes the
IPv4 header. Incoming truncated packets, invalid IP/TCP checksums and invalid
endpoints are rejected before allocating a flow. IPv6, unsupported protocols and
IPv4 fragments are counted separately. `spawn` retains the TCP-only API;
`spawn_with_udp` enables UDP on that exact same actor and backend.

`spawn_with_udp(backend, tcp_config, TunUdpPacketConfig)` returns the TCP handle,
TCP accepted receiver, and a `TunUdpPort`. Its `incoming` receiver yields owned
`UdpDatagram { source, destination, payload }`; its cloneable `outgoing` sender
admits one complete reply with `try_send`. Reply endpoints are explicit: use the
business destination as source and the application source as destination. UDP
session identity, route selection and authorization belong to the runtime owner;
this layer never opens physical sockets or creates a second packet backend.

Each directional UDP channel defaults to 64 datagrams and accepts an explicit
1..=4096 capacity. The ingress payload is allocated only after packet validation,
and each payload is at most MTU minus 28 bytes (1472 at MTU 1500, absolute IPv4
maximum 65507). Thus both channels together retain at most
`2 * capacity * (MTU - 28)` payload bytes, in addition to their fixed metadata and
the existing shared `packet_queue_capacity * MTU` output bound. Overflow drops
the newly received packet (`udp_ingress_dropped`) or returns `WouldBlock` to the
reply owner. Invalid reply length/address returns `InvalidInput` before queue
admission; stopped reply admission returns `BrokenPipe`. Each actor iteration
handles at most 32 ingress packets and 32 UDP replies; TCP egress shares the
same packet output capacity. Every other iteration admits UDP replies before
packet ingress/TCP egress; the alternate iteration admits TCP first. This keeps
a continuously full TCP queue from starving UDP, while preserving TCP's turn
under continuous UDP pressure. No UDP allocation is made in smoltcp's TCP socket
set and no dependency features or vendored source are changed.

UDP ingress requires exact IPv4 total length, IPv4 checksum, exact UDP length,
and a valid UDP checksum when present. A zero IPv4 UDP checksum is permitted;
replies always include IPv4 and UDP checksums. Empty payloads and odd lengths
are preserved. IPv4 options contribute to the checked header length/checksum
and are otherwise ignored; replies use a 20-byte IPv4 header, TTL 64 and DF.
Unspecified/multicast/limited-broadcast addresses, either port zero, invalid
lengths/checksums and the reserved IPv4 flag are rejected and counted as
`udp_invalid` plus `invalid_packets`. IPv4 fragmentation is unsupported: both
first fragments with MF and nonzero-offset fragments are dropped before UDP
interpretation, incrementing `udp_fragments` plus `unsupported_packets`. This
layer neither reassembles nor generates fragments. MTU and IPv4's 65535-byte
total length are checked independently of the VLESS frame limit in runtime.

`udp_received` counts validated incoming datagrams, including ingress overflow;
`udp_sent` counts UDP packets successfully committed to the packet backend.
Queued replies discarded at stop remain distinguishable from committed sends.
The runtime must drop its `incoming` receiver during shutdown before joining
the packet owner, releasing any buffered ingress. The actor closes and drains
the reply receiver, counts `udp_discarded_on_stop`, releases shared output and
closes the sole backend. `udp_queued_ingress` and `udp_queued_output` expose
remaining channel entries; the complete Core receipt verifies both are zero.

An incoming SYN allocates only a provisional passive socket. After processing
that one packet, the actor retains it only when pinned smoltcp 0.14.0 has moved
it from LISTEN to SYN-RECEIVED and its actual local/remote tuple matches the
packet's original destination/source exactly. TCP option/control rejection or
IP-layer rejection removes the provisional socket and flow immediately, counting
one refused flow. A rejected SYN therefore cannot leave a local-port listener
which might capture a later SYN from another source. The application handoff
checks the same tuple invariant and resets a mismatched owner before publishing
metadata or transferring payload. Duplicate SYNs retain their existing owner;
distinct sources connecting to one destination port retain separate owners.

A passive owner is one-shot throughout establishment. When an accepted RST
moves smoltcp from SYN-RECEIVED back to LISTEN, the same ingress call retires
the old flow/socket, signals its abort event, and counts the reset. It does not
wait for the bridge tick, because another source's SYN may be the next packet
in the same ingress batch. A rejected out-of-window RST which leaves the socket
in SYN-RECEIVED retains the waiting owner. Active fixture clients and ordinary
SYN retransmissions keep their separate lifecycle.

The actor polls a bounded packet batch every configured interval (default 5 ms).
This deliberately favors a simple bounded integration over performance claims.
Handshake and idle timeouts release flows. TCP segmentation, retransmission,
out-of-order assembly, windowing and FIN/RST processing belong to smoltcp.
Directional FIN shuts down one duplex direction while retaining the reverse
direction. `FlowAbort` is a distinct reset/timeout/stop notification and can be
awaited by the native outbound owner. Dropping a stream alone is directional EOF;
an outbound rejection or cancellation must also call `flow.abort.abort()`.

`TunTcpHandle::stop().await` signals cancellation, wakes the actor, aborts all
retained flows, closes the backend, and joins its sole task. An ordinary backend
failure is retained in `TunTcpReport.exit_error`; actor panic is a join error.
Stopping releases queued packets rather than waiting for an unavailable backend;
`packets_discarded_on_stop` records that count. Resource drain does not assert
wire drain or that an RST reached the application's TCP endpoint.
Dropping the handle requests cancellation, but callers that require a cleanup
receipt must await `stop`. Device and route cleanup belongs to the Windows
backend owner and its receipt, independently of TCP cleanup.

The TCP implementation is the unchanged published smoltcp **0.14.0** source in
`../../vendor/smoltcp-0.14.0`, licensed under 0BSD. The archive comes from
<https://static.crates.io/crates/smoltcp/smoltcp-0.14.0.crate> and has SHA-256
`b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f`.
Only `std`, `medium-ip`, `proto-ipv4`, and `socket-tcp` features are selected.
The interface uses [AnyIP](https://docs.rs/smoltcp/0.14.0/smoltcp/iface/struct.Interface.html#method.set_any_ip)
with a stack-local default route to accept original destinations. This is an
in-memory route and does not alter Windows routing. Dependency initialization
does not open a TUN device. The optional `test-support` feature exposes a real
smoltcp active endpoint for deterministic packet tests.
