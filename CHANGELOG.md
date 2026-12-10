# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow SemVer.

## [0.1.0] - 2026-12-10

First alpha release.

### Added
- Typed models for SSF 1.0 Final: transmitter configuration metadata, stream configuration,
  stream status, add/remove subject, verification request, verification and stream-updated events.
- All RFC 9493 subject identifier formats (incl. `aliases`), the SSF formats `jwt_id`,
  `saml_assertion_id`, `ip-addresses`, complex subjects, proprietary formats, and SSF 8.1.3.1
  subject matching.
- All CAEP 1.0 and RISC 1.0 event types with their claims; unknown members and values are preserved.
- SET builder, signer (RS*/PS*/ES256/ES384, HS256 for testing) and verifier (typ, alg, signature,
  iss, aud, iat, jti, events, sub_id, txn option, no `sub`/`exp`), JWKS export/import.
- Transmitter engine with `StreamStore` trait and in-memory store: stream CRUD with PATCH/PUT
  semantics, status with hold/flush, subjects, verification with `min_verification_interval`,
  transmitter-initiated stream-updated events, routing by subject and `events_delivered`.
- Push delivery client (RFC 8935, error bodies, retry policy) and push receiver handler.
- Poll endpoint logic (RFC 8936: ack, setErrs, maxEvents, long polling, redelivery) and poll client.
- Receiver-side management client with configuration discovery and validation.
- `axum` feature: transmitter and receiver routers. Examples: transmitter and receiver binaries.
- `ssf` CLI: `decode`, `verify`, `generate`, `config`, `jwks`, `events`.
- 80 JSON test vectors extracted from the SSF, CAEP, RISC, RFC 9493 and RFC 8936 documents.
