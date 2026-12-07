# Security Policy

## Security Boundaries & Design Guarantees

`hatchgate` is built as a **fail-closed DMZ front door** in front of local AI factories, agent fleets, and coding harnesses:

- **Zero-trust defaults:** Non-loopback binds (`0.0.0.0`, `::`, LAN) are refused by `hatchgate doctor` unless TLS termination, per-tenant authentication, and durable quotas are configured.
- **No silent local-file credential fallback:** Remote authentication checks only credentials presented on the wire against hashed credentials in `gateway.db`.
- **Single-transaction pairing defense:** `POST /v1/pair/redeem` locks the ticket row, performs non-short-circuiting constant-time checks, atomically burns tickets after 5 failed attempts, and returns one indistinguishable `401 invalid_or_expired_pairing_ticket` error.
- **TOCTOU-free outbound SSRF protection:** Outbound worker calls resolve DNS once, enforce an all-records public-IP allowlist (including IPv4-mapped IPv6, NAT64, CGNAT, ULA, loopback, and cloud metadata blocks), and dial the pinned IP directly while preserving TLS SNI and origin SAN verification.

## Reporting a Vulnerability

Please open a private GitHub Security Advisory on `onicarps/hatchgate` or contact the repository maintainer directly. Do not open public issues with exploit details or active credentials.
