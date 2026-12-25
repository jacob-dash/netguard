# Changed copy of tiny_http 0.12.0

The published 0.12.0 is the newest release and is tied to rustls 0.20, which has known advisories
(RUSTSEC-2024-0336: a client can make the server's TLS handshake loop forever) and pulls in ring 0.16.

Changed here, everything else is as published (tests, examples, benches and CI files left out):
- `Cargo.toml`: rustls 0.23 with ring; `rustls-pemfile` and the development dependencies removed.
- `src/ssl/rustls.rs`: ported to the rustls 0.23 API.

`Cargo.toml` of Netguard points to this folder under `[patch.crates-io]`. When tiny_http publishes a
release on a current rustls, delete this folder and that entry.
