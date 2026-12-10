# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow SemVer.

## [0.3.2] - 2026-12-10

### Fixed
- `retry_retained` and re-enabling a stream no longer take the held queue out of the store before
  pushing. With `FileStore` the empty queue was written to disk first, so a crash, or a cancelled or
  timed-out `retry_retained` future, lost every kept SET. Kept SETs are now removed only after they were
  delivered or rejected (a crash can at worst deliver a few SETs twice).
- A `retry_retained` pass while the receiver is still down no longer rewrites the `FileStore` file once
  per kept SET (quadratic cost, holding the store's write lock): a pass that fails at once writes
  nothing, and delivered SETs are removed in batches of 64.
- A retry pass re-checks the stream status before every push and stops when the receiver pauses,
  disables or deletes the stream meanwhile (SSF 1.0 Section 8.1.2.1). Previously it kept pushing from
  the record read when the pass started.
- A push that fails during a retry pass is kept after the older SETs instead of before them.
- Re-enabling a paused poll stream moves its held SETs to the poll queue in one store change.
- `set_status` (and so `expire_inactive`) no longer writes back the stream record it read before
  pushing the stream-updated event; changes made during the push (e.g. `add_subject`) are kept.
  `expire_inactive_at` re-reads each stream right before deciding, so receiver activity while
  earlier streams were handled counts.

### Added
- `Transmitter::with_max_held(n)`: per-stream limit for the held queue (default unlimited).
- `Transmitter::try_new`: returns the options validation error instead of panicking.
- `StreamStore::peek_held`, `held_len`, `remove_held` and `release_held`, with default
  implementations built on the existing methods, so custom stores keep compiling; `MemoryStore` and
  `FileStore` implement them atomically.

### Documentation
- Upgrade note for 0.3.0 that was missing: streams created before 0.3.0 that already carried an
  `inactivity_timeout` (advertised but not enforced then) become subject to expiry as soon as the
  application calls `expire_inactive`.
- README: held-queue limit and `FileStore` cost of kept SETs (Limitations), duplicate delivery after a
  crash (assumption 12).

## [0.3.1] - 2026-12-10

### Fixed
- A stream-updated (status) SET whose push failed was retained and could be replayed after a later
  status change, e.g. an old "paused" event delivered after the receiver had re-enabled the stream.
  Stream-updated SETs are no longer retained (SSF 1.0 Section 8.1.2.1 allows dropping held events that
  later events make outdated).
- Disabling a stream that is already paused (`set_status` or `InactivityAction::Disable`) no longer pushes
  a stream-updated event over the paused stream (SSF 1.0 Section 8.1.2.1); `set_status` sends the
  "before stopping" event only for streams that are enabled. Documented as README assumption 13.
- `retry_retained` now stops at the first renewed retryable failure even when `retain_failed_pushes` is
  off, and keeps that SET and all later ones in order, as documented. Previously it tried and dropped the
  whole queue.
- Deleting a stream (receiver `DELETE` or `InactivityAction::Delete`) wakes pending long polls, which now
  answer 404 instead of waiting for `long_poll_timeout` and returning 200 with no SETs.
- `inactivity_timeout = Some(0)` is rejected: new `TransmitterOptions::validate`, and `Transmitter::new`
  panics on invalid options. Previously every stream expired on the first check.

### Documentation
- README: delivery order after a push outage (assumption 14), deleted streams and long polls
  (assumption 15), and how `retain_failed_pushes` treats SETs already kept (assumption 12).
- For the record: 0.3.0 added 8 tests in total (7 transmitter unit tests and 1 `FileStore` restart
  test). This release adds 5 regression tests.

## [0.3.0] - 2026-12-10

### Added
- `inactivity_timeout` enforcement (SSF 1.0 Section 8.1.1): `Transmitter::expire_inactive` /
  `expire_inactive_at` pause, disable or delete (`TransmitterOptions::inactivity_action`, default pause)
  streams whose timeout elapsed without eligible receiver activity, and send the required stream-updated
  event before pausing/disabling. Returns an `InactivityReport`.
- Retry of failed pushes: with `TransmitterOptions::retain_failed_pushes` (default on) a SET whose push
  failed with a retryable error is kept in the stream's held queue (persisted by `FileStore`);
  `Transmitter::retry_retained` re-sends kept SETs oldest first and stops at the first renewed failure.
  `PublishReport::retained` lists them.
- The transmitter example runs both housekeeping calls once a minute.

### Changed
- Transmitter-initiated status changes (`set_status`) no longer count as receiver activity.
- Breaking: `PublishReport` has a new public field `retained`; code that builds it with a struct literal
  must add it (or use `..Default::default()`). `TransmitterOptions` has two new fields.
- A SET whose push failed with a retryable error is no longer dropped by default; set
  `retain_failed_pushes = false` for the old behaviour.

## [0.2.1] - 2026-12-10

### Security
- `FileStore` creates its file (and temp file) with mode `0600` on Unix. The file contains each stream's
  push `authorization_header`; the README and API docs now say so explicitly.

### Fixed
- `FileStore`: a failed write is rolled back, so a later successful write no longer persists a change the
  caller was told had failed. Mutations are serialised, so every written snapshot is consistent.
- `FileStore`: removing leftover queues/held SETs of an unknown stream is persisted.
- `FileStore::open` fails early if the parent directory does not exist, reports an unsupported `version`
  even when the file has a different shape, and rejects unknown fields instead of dropping them on rewrite.
- Temp file names are unique per write (no clash between processes), removed after a failed write, and the
  directory is fsynced after the rename on Unix.

### Tests
- Held SETs across restart, rollback, concurrent writers, leftover queues, permissions, version/shape
  detection, RS256/ES256 tamper property test; temp dirs are cleaned up.

## [0.2.0] - 2026-12-10

### Added
- `FileStore`: a file-backed `StreamStore` that persists streams, poll queues and held SETs in one
  JSON file (atomic write via temp file + rename). A corrupt or unknown-version file is an error and
  is never overwritten. `StreamRecord` and `QueuedSet` are now `Serialize`/`Deserialize`.
- Property-based robustness tests (`proptest`): random and spec-shaped JSON through all typed models,
  random/tampered tokens through the SET verifier and decoder.

### Changed
- README: the "in-memory store loses data on restart" limitation is narrowed to `MemoryStore`.

## [0.1.1] - 2026-12-10

### Security
- SSRF protection for push delivery: new `EndpointPolicy` (default strict: https only, no
  loopback/private/link-local/CGNAT/unique-local/multicast/unspecified/metadata addresses), checked
  on stream create/update and again after DNS resolution at connect time (custom resolver blocks DNS
  rebinding); redirects disabled; proxies ignored; 5 s timeout. `allow_local_development()` is the
  explicit opt-in used by the examples and tests.
- `min_verification_interval` now defaults to 60 seconds.

### Fixed
- `publish` pushes to matching streams concurrently (bounded, `max_concurrent_pushes`, default 16),
  so one slow receiver no longer delays delivery to all others.
- `ssf decode` exits with code 1 when it reports structure problems (wrong `typ`, claims that do
  not parse such as `events` as an array).
- The push receiver router answers authentication failures with RFC 8935 `400`
  `authentication_failed` instead of a bare `401`.

### Added
- `PushError::Blocked`, `PushClient::with_policy`, `delivery::policy::is_blocked_ip`.
- Regression tests for each fix (47 tests in total).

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
