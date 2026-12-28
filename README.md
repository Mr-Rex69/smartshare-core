# smartshare-core

Shared Rust core library for **SmartShare** — unifying local-first Android ↔ Linux file/folder streaming, Universal Clipboard, and future Continuity features (App Streaming, Quick Share interop, Notifications/Handoff, Camera/Audio).

## Phase 1 Capabilities
- **Ed25519 identity & pairing**: self-signed TLS 1.3 certs (`rcgen` + `rustls`), SHA-256 device fingerprint, 6-digit SAS verification code, and `smartshare://pair?...` QR URIs.
- **Direct resumable streaming**: QUIC (`quinn`) bidirectional binary streams straight from disk to disk with `.smartshare-part` staging, byte-offset resume, folder tree preservation, path-traversal protection, and SHA-256 integrity checks.
- **Universal Clipboard**: text & image sync with SHA-256 echo-loop prevention (`EchoGuard`).
- **Pluggable discovery/transport**: mDNS LAN discovery (`_smartshare._udp.local.`) behind traits so BLE, Wi-Fi Direct/Hotspot, and optional WAN relays can plug in later.
- **Trust policy**: auto-accept from paired devices; prompt for unpaired senders.

## Running Tests
```bash
cargo test
```

## Layout
- `src/identity.rs` — Ed25519 keys, X.509 cert gen, SAS codes, pairing URIs, `rustls` verifiers
- `src/store.rs` — atomic JSON device/pairing/settings store
- `src/protocol.rs` — length-prefixed JSON control frames & raw binary stream headers
- `src/transfer.rs` — safe path resolution, staging, byte-offset resume, SHA-256 verification
- `src/clipboard.rs` — text/image payloads and echo-loop guard
- `src/transport.rs` — mDNS discovery + QUIC endpoint helpers + pluggable traits
- `src/node.rs` — `SmartShareNode` high-level runtime & `NodeEvent` broadcast
