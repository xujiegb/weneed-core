# Local TCP ClientHello profiles

This workspace extends rustls 0.23.46 with three closed, opt-in browser profiles
from Xray-core v26.6.27 (45cf2898ab12e97a55dd8f1f3d78d903340bdc9e), using
uTLS v1.8.3-0.20260301010127-aa6edf4b11af (aa6edf4b11af82e110eea845bb2983d30138d651),
stock Go 1.26.8 (`Golang1_26_8`), and per-connection CSPRNG randomization
(`Randomized`).
The descriptor source is that uTLS version's `u_parrots.go` and its actual Xray
transport adapters. `UTLS_PROFILE_LICENSE` retains uTLS's license notice.

`client/hello_profile.rs` owns versioned cipher, signature, group and extension
policies, Chrome's allowed shuffle, GREASE/ECH, per-connection additional real
key exchanges, and `Randomized` per-connection CSPRNG generation. Chrome133/Safari26_3
send independent classical shares; Firefox148 reuses the hybrid component and
sends P-256. `Randomized` is based directly on the modern default
`CryptoProvider` (never mounting `with_tls12_legacy` or `with_tls12_cbc`): it
draws groups strictly from modern ECDHE (`X25519`, `secp256r1`, `secp384r1`,
optional `secp521r1`) and modern PQ hybrids (`X25519MLKEM768`, optional
`secp256r1MLKEM768`, never standalone ML-KEM groups); offers only the 3 TLS 1.3
AEAD suites (elevating ChaCha20 weight when no AES hardware is detected) and
modern TLS 1.2 `ECDHE-*` AEAD suites (never static RSA, 3DES, or CBC-SHA1);
offers only modern SHA-256+ / Ed25519 signature schemes (never SHA-1);
enforces outer TLS 1.3 preference consistency on GREASE ECH HPKE AEAD; and
always determines `effectiveSupportedGroups` first before deriving deduplicated
`KeyShare` entries in identical relative order (`KeyShare ⊆ effectiveSupportedGroups`,
including matching GREASE codepoint and guaranteed usable X25519 exchange for
REALITY). Session-ID authentication uses the same classical exchange as Xray.
IP identities omit SNI and retain verification.

The changes in `client/hs.rs` / `client/tls13.rs` preserve private keys through
server selection and HRR, and align hardware-AES cipher priorities without
pruning: without host AES-GCM hardware, unprofiled default `rustls` clients
promote ChaCha20 first in TLS 1.3 and default TLS 1.2 lists (`Chrome133` switches
its cipher suites and GREASE ECH HPKE AEAD together via `chrome_cipher_suites`
and `grease_ech`, while `Firefox148` and `Safari26_3` keep static cipher lists).
Server suite selection (`server/hs.rs`) skips `0x?A?A` GREASE and SCSV entries
when inspecting the client's first offered suite for the negotiated version and
prefers `ChaCha20-Poly1305` whenever `!server_has_aes_hw || client_first_is_chacha20`.
Profile HRR admission follows its actual wire offers,
requires a TLS1.3 cipher, rejects already-offered groups even with a cookie, and
does not confuse the provider's extra capabilities with advertised capabilities.
New-group HRR removes prior shares; cookie-only HRR retains them. Existing
extension relative order, random, session ID and GREASE ECH survive HRR.

The `browser-profiles` feature supplies Zlib/Zstd certificate decompression only
to selected profiles. It does not add algorithms to unprofiled default hellos.
Zstd uses pinned pure-Rust ruzstd 0.9.1 / twox-hash 2.1.5, checks exact output,
frame end, trailing input and checksum, and bounds the window to 8 MiB.
Received compression algorithms must have actually been advertised by the profile.

Legacy ciphers/signatures/groups and uTLS's Fake* extensions are wire
advertisements, not new implementations of those negotiation capabilities.
Session resumption is disabled on the frozen browser/Go profiles (permitted on
`Randomized` when `Resumption` is enabled); real ECH and 0-RTT are not enabled
by these profiles. QUIC/H3 cannot use the TCP profiles.

The generated `Cargo.toml` is the active local manifest; `Cargo.toml.orig` retains
its upstream package identity. The surrounding workspace's Cargo.lock and fixed
toolchain are the build input. See `docs/browser-hello-20261020` in the Rust
workspace for configuration, independent comparison, actual captures and limits.
