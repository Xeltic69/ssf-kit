# ssf-kit

[![CI](https://github.com/Xeltic69/ssf-kit/actions/workflows/ci.yml/badge.svg)](https://github.com/Xeltic69/ssf-kit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Xeltic69/ssf-kit?sort=semver)](https://github.com/Xeltic69/ssf-kit/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Language](https://img.shields.io/github/languages/top/Xeltic69/ssf-kit)
[![Last commit](https://img.shields.io/github/last-commit/Xeltic69/ssf-kit)](https://github.com/Xeltic69/ssf-kit/commits/main)
![status: alpha](https://img.shields.io/badge/status-alpha-orange)

A Rust crate and CLI for the OpenID **Shared Signals Framework 1.0**, **CAEP 1.0** and **RISC 1.0**
(all Final, September 2025), for both sides of the wire. It gives you typed models for every event,
subject identifier and management API message; a Security Event Token (SET) builder, signer and
verifier; a transmitter engine (stream management, subject routing, verification, stream-updated
events) behind a storage trait; push (RFC 8935) and poll (RFC 8936) delivery for transmitters and
receivers; and optional axum routers. Identity providers can use it to *emit* session-revoked,
credential-change or account-disabled signals; relying parties can use it to *receive and verify* them.

**Status: alpha.** APIs may change. Not yet run against the OpenID conformance suite.

## Why this exists / what exists already

Shared Signals became final in September 2025, but most open-source code covers only the receiver
side or a demo transmitter:

| Project | Language | Scope (as of December 2026) |
|---|---|---|
| [SGNL-ai/caep.dev](https://github.com/SGNL-ai/caep.dev) | Go | SET library and receiver (vendor-backed, 19 stars) |
| [duo-labs/sharedsignals](https://github.com/duo-labs/sharedsignals) | Python | 26 stars, last push March 2025 |
| [easyssf/easyssf-java](https://github.com/easyssf/easyssf-java) | Java | 15 stars, young project |
| [authkestra-ssf](https://crates.io/crates/authkestra-ssf) | Rust | ingest and validate SETs, part of the authkestra framework |
| [oidc-caep-risc](https://crates.io/crates/oidc-caep-risc) | Rust | confidential OIDC relying party with one CAEP/RISC poll stream |

There was no standalone Rust library that implements a *transmitter* (stream management API,
subject routing, push and poll queues) together with the receiver side. Rust identity providers are
asking for exactly that:

* Rauthy: [sebadob/rauthy#1729 "Add CAEP/SSF support"](https://github.com/sebadob/rauthy/issues/1729)
* Kanidm: [kanidm/kanidm#3599 "Please consider support for Shared Signals Framework (SSF)"](https://github.com/kanidm/kanidm/issues/3599)

`ssf-kit` is framework-agnostic (the engine has no HTTP dependency), so an IdP can mount it in its
own server or use the provided axum routers.

## Supported specifications

| Spec | What is implemented |
|---|---|
| [OpenID Shared Signals Framework 1.0 Final](https://openid.net/specs/openid-sharedsignals-framework-1_0-final.html) | subject members (simple/complex), `jwt_id`/`saml_assertion_id`/`ip-addresses` formats, SET profile (typ, no `sub`/`exp`, `iss`, `aud`, `txn`), transmitter configuration + discovery, stream configuration/status/subjects/verification, stream-updated, `inactivity_timeout` enforcement (pause/disable/delete, 8.1.1) |
| [OpenID CAEP 1.0 Final](https://openid.net/specs/openid-caep-1_0-final.html) | all 8 event types with their claims |
| [OpenID RISC 1.0 Final](https://openid.net/specs/openid-risc-1_0-final.html) | all 14 event types (incl. deprecated `sessions-revoked`), Google `subject_type` compatibility |
| [RFC 8417](https://www.rfc-editor.org/rfc/rfc8417) Security Event Token | claims model, explicit typing |
| [RFC 8935](https://www.rfc-editor.org/rfc/rfc8935) Push delivery | client (202/400 handling, error codes, retries) and receiver handler |
| [RFC 8936](https://www.rfc-editor.org/rfc/rfc8936) Poll delivery | transmitter endpoint logic (ack, setErrs, maxEvents, returnImmediately, long poll, redelivery) and client |
| [RFC 9493](https://www.rfc-editor.org/rfc/rfc9493) Subject Identifiers | all 8 formats incl. `aliases` |

## Install

From GitHub (not published on crates.io):

```sh
cargo add --git https://github.com/Xeltic69/ssf-kit ssf-kit
# with axum routers:
cargo add --git https://github.com/Xeltic69/ssf-kit ssf-kit --features axum
# the CLI:
cargo install --git https://github.com/Xeltic69/ssf-kit ssf-kit
```

Features: `client` (default; reqwest-based HTTP clients), `cli` (default; the `ssf` binary, which
also enables `axum` for `ssf listen`), `axum` (routers). Library-only users can set
`default-features = false`.

## Quickstart: transmitter

```rust,ignore
use std::sync::Arc;
use ssf_kit::{Algorithm, Audience, SecEvent, SetSigner, SubjectId};
use ssf_kit::delivery::push::PushClient;
use ssf_kit::transmitter::{MemoryStore, ReceiverContext, StaticBearerAuth, Transmitter, TransmitterOptions};

let signer = SetSigner::from_pem(Algorithm::ES256, &std::fs::read("key.pem")?, Some("key-1".into()))?;
let engine = Arc::new(
    Transmitter::new(TransmitterOptions::new("https://idp.example.com"), MemoryStore::new(), signer)
        .with_pusher(Arc::new(PushClient::new())),
);
// Map receiver credentials to a receiver identity and audience.
let auth = StaticBearerAuth::new().with_token("token-of-rp1", ReceiverContext {
    receiver_id: "rp1".into(),
    audience: Audience::One("https://rp1.example.com".into()),
});
// Serves /.well-known/ssf-configuration, /jwks.json, /ssf/stream, /ssf/status,
// /ssf/subjects:add, /ssf/subjects:remove, /ssf/verify and /ssf/poll/{stream_id}.
let app = ssf_kit::axum::transmitter_router(engine.clone(), Arc::new(auth));

// Later, when a session is revoked:
engine.publish(&SecEvent::session_revoked(Some(ssf_kit::set::now())),
               &SubjectId::email("alice@example.com"), Some("txn-123".into())).await?;
```

`publish` signs one SET per matching stream (subject added to the stream, or `default_subjects: ALL`;
event type in `events_delivered`; stream not disabled), pushes it or queues it for polling, and holds it
while the stream is paused.

Two housekeeping calls are meant to run periodically (e.g. from a `tokio::time::interval`):

```rust,ignore
// SSF 1.0 8.1.1: pause (or disable/delete, see `TransmitterOptions::inactivity_action`) streams whose
// `inactivity_timeout` (set via `TransmitterOptions::inactivity_timeout`) elapsed without receiver
// activity; a stream-updated event is sent before pausing/disabling.
let expired = engine.expire_inactive().await?;
// Push SETs that failed with a retryable error (transport error, 5xx, 408, 429) are kept in the
// stream's held queue (`retain_failed_pushes`, default on); this retries them oldest first.
let retried = engine.retry_retained().await?;
```

To keep streams and queued SETs across restarts, replace `MemoryStore::new()` with
`FileStore::open("ssf-store.json")?` (the file holds signed SETs **and** the receivers' push credentials, i.e. each stream's
`authorization_header`, in plaintext: on Unix it is created with mode `0600`; on other platforms restrict
its permissions yourself. The parent directory must exist, and one file must not be shared by several processes).

## Quickstart: receiver

```rust,ignore
use ssf_kit::client::TransmitterClient;
use ssf_kit::delivery::SetReceiver;
use ssf_kit::stream::{AddSubjectRequest, Delivery, StreamConfigRequest};
use ssf_kit::{SetVerifier, SubjectId, event::uri};

let client = TransmitterClient::discover("https://idp.example.com", Some("Bearer token-of-rp1".into()),
                                         &Default::default()).await?;   // fetch + validate metadata
let verifier = SetVerifier::new("https://idp.example.com")
    .with_audience(["https://rp1.example.com"])
    .with_jwks(&client.jwks().await?)?;
let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
let receiver = std::sync::Arc::new(SetReceiver::new(verifier).with_sink(tx));
let app = ssf_kit::axum::receiver_router("/ssf/events", receiver, Some("Bearer push-secret".into()));

let stream = client.create_stream(&StreamConfigRequest {
    delivery: Some(Delivery::push("https://rp1.example.com/ssf/events", Some("Bearer push-secret".into()))),
    events_requested: Some(vec![uri::SESSION_REVOKED.into()]),
    ..Default::default()
}).await?;
client.add_subject(&AddSubjectRequest { stream_id: stream.stream_id, subject: SubjectId::email("alice@example.com"), verified: None }).await?;
while let Some(set) = rx.recv().await { /* set.claims.event()? -> SecEvent::SessionRevoked(..) */ }
```

For poll delivery use `ssf_kit::delivery::poll::PollingReceiver`, which acknowledges accepted SETs and
reports failed ones via `setErrs` on the next request.

To log *why* SETs are refused, add `.with_rejection_sink(tx)` to the `SetReceiver`: every rejection
(failed verification or `state` check, wrong `Content-Type`, wrong `Authorization` header in
`receiver_router`, poll member name that is not the SET's `jti`) arrives as a `RejectedSet { jti, error }`
with the same error the transmitter gets.

Runnable versions: `examples/transmitter.rs` and `examples/receiver.rs`
(`cargo run --example transmitter --features axum`, then
`cargo run --example receiver --features axum -- push alice@example.com`).

## CLI

```text
ssf decode <SET|file|->                       decode without verifying, check SSF structure
ssf verify <SET> --iss <ISS> [--aud <AUD>] (--jwks <file|url> | --key <pem> --alg ES256 | --hs256-secret <s>)
ssf generate --iss <ISS> --aud <AUD> --event session-revoked --sub-email a@example.com --key key.pem [--print-jwks]
ssf config <ISSUER> [--risc] [--json]         fetch /.well-known/ssf-configuration and validate it
ssf config --file metadata.json [ISSUER]      validate a local document
ssf jwks <file|url>                           check that a JWKS loads as SET verification keys
ssf push <SET|file|-> <ENDPOINT> [--authorization V] [--allow-local]     deliver a SET (RFC 8935)
ssf listen --iss <ISS> (--jwks|--key|--hs256-secret ...) [--addr 127.0.0.1:8080] [--path /events]
           [--authorization V] [--count N]   local push endpoint, one JSON line per SET
ssf poll <ENDPOINT> --iss <ISS> (--jwks|...) [--authorization V] [--max-events N] [--wait] [--ack]
                                              fetch and verify SETs (RFC 8936), one JSON line per SET
ssf events                                    list known event type URIs
```

`decode` and `verify` take `--json` to print one JSON object (`valid`, `error`, `header`, `claims`,
`problems`, `notes`) for scripts and CI checks.

**Testing a receiver or transmitter.** `push`, `listen` and `poll` exercise the delivery side of a real
implementation without writing code:

```sh
# Receiver under test: send it a signed test SET (configure it to trust the keys in jwks.json).
ssf generate --iss https://tr.example.com --aud https://rp.example.com --sub-email a@example.com \
    --key key.pem --kid k1 --print-jwks 2>jwks.json \
  | ssf push - https://rp.example.com/ssf/events --authorization "Bearer push-secret"

# Transmitter under test (push): register http://<host>:8080/events as the stream's endpoint_url.
ssf listen --addr 0.0.0.0:8080 --iss https://idp.example.com --aud https://rp.example.com \
    --jwks https://idp.example.com/jwks --authorization "Bearer push-secret"

# Transmitter under test (poll): look at pending SETs, then acknowledge them.
ssf poll https://idp.example.com/ssf/poll/<stream_id> --iss https://idp.example.com \
    --jwks https://idp.example.com/jwks --authorization "Bearer rp-token"
ssf poll ... --ack
```

Each received SET is one JSON line on stdout, `{"status":"accepted","jti":...,"claims":{...},"token":...}`
or `{"status":"rejected","jti":...,"err":"invalid_key","description":...}`, so the output can be piped
into `jq`. `poll` without `--ack` acknowledges nothing (the transmitter will deliver the same SETs again);
with `--ack` it sends one acknowledge-only request (`maxEvents: 0`, `returnImmediately: true`, RFC 8936
Section 2.4.2) with `ack` for verified SETs and `setErrs` for rejected ones. `push` uses the same strict
endpoint policy as the transmitter (https, public addresses only) unless `--allow-local` is given.
`push` exits 1 when the receiver rejects the SET (HTTP 400 with an RFC 8935 error), `poll` exits 1 when
any SET was rejected.

Exit codes: 0 valid, 1 invalid (problems on stdout), 2 usage, input or I/O error (one `error:` line
on stderr). The CLI never panics on malformed input (property-tested: random arguments, garbage
tokens, non-object payloads, closed stdout pipes). Generate a test key with
`openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem`.

## Tested against

* **Spec examples:** all 80 JSON examples from SSF 1.0, CAEP 1.0, RISC 1.0, RFC 9493 and RFC 8936
  (`tests/vectors/`, reusable by other implementations) parse into the typed models and serialize back
  to identical JSON; 28 example SETs pass the claim checks; the 3 subject-matching examples of SSF
  8.1.3.1 give the expected results. Two source examples needed fixes (a trailing comma in RISC
  Figure 2; SSF Figures 1-2 are bare members) - see `tests/vectors/README.md`.
* **End-to-end:** `tests/end_to_end.rs` runs a transmitter and a receiver on localhost and delivers a
  CAEP session-revoked event via push and via poll (plus verification with `state`, pause/hold/enable,
  `setErrs` reporting, 401/404 handling).
* **Persistence:** `tests/file_store.rs` restarts a transmitter on the same `FileStore` file and checks that
  streams, unacknowledged poll SETs, held SETs and acknowledgements survive, that a corrupt, unknown-version or
  unknown-field file is never overwritten, that a failed write is rolled back, that concurrent writers do not lose
  data, and (on Unix) that the file is created with mode `0600`.
* **Robustness:** `tests/robustness.rs` (property tests, 512 cases each) feeds random and spec-shaped JSON to
  all typed models and random/tampered tokens to the SET verifier: no panics, accepted values round-trip,
  and every single-character change to a signed SET (HS256, RS256 and ES256) is rejected, except changes to
  unused base64url padding bits that leave the decoded token identical.
* **CLI delivery:** `tests/cli_delivery.rs` runs `ssf listen` and `ssf push` as separate processes
  (wrong `Authorization`, forged signature, accepted SET, strict policy without `--allow-local`) and
  `ssf poll --ack` against a recording poll endpoint that returns a valid, a forged and a misnamed
  SET (checks the exact poll and acknowledge-only request bodies). Manually checked: an ES256 SET from
  `ssf generate --print-jwks` piped into `ssf push` is accepted by `ssf listen --jwks`.
* **Public transmitters (fetched 2026-12-10 with `ssf config` / `ssf jwks`):**

  | Issuer | Result |
  |---|---|
  | `https://ssf.caep.dev` | parses, 0 errors; warning: `spec_version` is `1_0-ID2` (draft, not final); no add/remove subject endpoints advertised; JWKS 1/1 RS256 key loads |
  | `https://ssf.stg.caep.dev` | same as above |
  | `https://accounts.google.com` (legacy `/.well-known/risc-configuration`) | parses, 0 errors; warnings: no `spec_version` (implies 1_0-ID1), legacy delivery method `http://schemas.openid.net/secevent/risc/delivery-method/push`; 4 non-SSF `get_/update_*_endpoint` members kept; JWKS 2/2 RS256 keys load |

  Receiving real SETs from these services needs an account/registration, which was not done.
* **Not yet tested:** the [OpenID Foundation conformance suite](https://openid.net/certification/) has
  SSF transmitter and receiver test plans; running it is the next step.

## Documented assumptions

Where the specs leave room, `ssf-kit` does the following:

1. **Simple vs complex subject matching** (not defined by SSF 8.1.3.1): a simple subject matches a
   complex subject if one member of the complex subject is identical to it. `aliases` match if any alias
   matches. Simple subjects are compared exactly (no email canonicalization).
2. **`events_requested` absent** on create/PUT: `events_delivered` is empty (the spec defines delivered
   events as a subset of supported ∩ requested).
3. **Poll stream `endpoint_url`** is `{base_url}/ssf/poll/{stream_id}`; a receiver-supplied URL is ignored.
4. **Unknown enum values** (e.g. an unlisted `credential_type`) are kept as `Other(..)` instead of
   rejecting the event; `SecEvent::validate()` reports MUST violations.
5. **`reason_admin`/`reason_user`** accept a language map (CAEP) or a plain string (RISC 2.7 does not
   define the format).
6. **Verification events:** a `state` the receiver did not request is answered with `invalid_state`;
   verification events without `state` (transmitter-initiated) are accepted.
7. **Duplicate SETs** (same `jti`) are acknowledged (202 / ack) but not forwarded twice.
8. **SET errors to RFC 8935 codes:** bad signature or unknown `kid` → `invalid_key`; wrong `iss` →
   `invalid_issuer`; wrong `aud` → `invalid_audience`; everything else → `invalid_request`.
9. **Push retries:** transport errors, 5xx, 408 and 429 are retried (default 3 attempts, exponential
   backoff); RFC 8935 error responses are not.
10. **Unacknowledged poll SETs** are redelivered after `redelivery_after_secs` (default 60).
11. **Inactivity (SSF 8.1.1):** each stream gets the transmitter's `inactivity_timeout` at creation.
    Eligible activity is every management call that references the stream (read/update/replace
    configuration, status read/update, add/remove subject, verification) and, for poll streams, a
    poll; listing all streams without a `stream_id` does not count, nor do transmitter-initiated
    status changes. The stream expires once `now - last_activity >= inactivity_timeout`.
    `inactivity_timeout = Some(0)` is rejected (`TransmitterOptions::validate`; `Transmitter::new`
    panics, `Transmitter::try_new` returns the error): it would expire every stream on the first check.
    `expire_inactive` re-reads each stream right before acting on it, so activity while earlier
    streams were handled counts.
12. **Retained failed pushes** are kept in the same per-stream queue as SETs held while paused, so
    pausing keeps them, re-enabling delivers them, and disabling drops them (as for held SETs).
    `retain_failed_pushes` only decides whether a *new* failure is kept: SETs already kept stay kept
    (and `retry_retained` still stops at the first renewed failure) after it is turned off.
    Stream-updated (status) SETs are never retained: a later status change supersedes them, and
    replaying an old "paused" after the receiver re-enabled the stream would report a stale status
    (SSF 1.0 Section 8.1.2.1 lets a transmitter drop held events that later events make outdated).
    A kept SET is removed from the store only after it was delivered or rejected (removals are
    batched), so a crash or a cancelled `retry_retained` never loses kept SETs but can deliver a
    few of them twice; receivers detect duplicates by `jti` (RFC 8417 Section 2.2). A retry pass
    re-reads the stream status before every push and stops once the stream is paused, disabled or
    deleted (SSF 1.0 Section 8.1.2.1).
13. **Stream-updated events and paused streams:** SSF 1.0 Section 8.1.5 requires the event for a
    change from "enabled" to "paused"/"disabled" (sent before stopping) and for a change to
    "enabled" (sent after re-enabling); Section 8.1.1 says a transmitter that pauses or disables a
    stream for inactivity MUST send it; Section 8.1.2.1 says the transmitter MUST NOT transmit
    events over a paused stream. ssf-kit resolves this conflict by sending no event when a stream
    that is already paused (e.g. by the receiver) is disabled, by `set_status` or by
    `InactivityAction::Disable`; the receiver sees the new status via the status endpoint.
14. **Delivery order:** SETs on one stream are delivered in order, except after a push outage: while
    older SETs are kept for retry, new `publish` calls push directly to the recovered receiver, and
    the kept SETs follow on the next `retry_retained` (or re-enable). SSF and RFC 8935 do not
    require ordered delivery; receivers that care should order by `iat`/`txn`.
15. **Deleted streams and long polls:** deleting a stream (receiver `DELETE` or
    `InactivityAction::Delete`) wakes pending long polls on it, which answer 404.
16. **Poll member names:** RFC 8936 Section 2.3 says each member name of `sets` "is the `jti`" of
    that SET. `PollingReceiver` rejects a member whose SET carries a different `jti` with
    `invalid_request` in `setErrs` (and does not acknowledge it), so it never acknowledges a SET it
    did not receive under that name.

## Limitations

* No JWE (encrypted SETs) and no unsigned (`alg: none`) SETs.
* `MemoryStore` loses data on restart; `FileStore` (one JSON file, rewritten atomically after every change)
  persists streams, poll queues and held SETs for single-process deployments (a failed write is reported
  and rolled back; the file also contains push credentials, see above). For several instances or
  large queues implement `StreamStore` for a database.
* `inactivity_timeout` and push retries are enforced only when the application calls
  `expire_inactive` / `retry_retained` (no built-in background task). The held queue (paused
  streams and retained failed pushes) is unlimited by default; a receiver that stays unreachable
  accumulates SETs until the stream is disabled, deleted or expired. Set a per-stream limit with
  `Transmitter::with_max_held(n)`; further SETs are then reported as failed and not kept. With
  `FileStore` every kept SET costs one rewrite of the whole file when it is added (and the file
  grows with the queue); a retry pass that fails at once writes nothing, and a successful one
  rewrites the file once per 64 delivered SETs. After an outage, retained SETs can arrive after
  newer ones (assumption 14).
* Authentication of management/poll requests is pluggable (`Authenticator`); only a static bearer-token
  implementation is included (no OAuth token introspection).
* Push delivery runs inside `publish` (concurrently across streams, bounded by
  `max_concurrent_pushes`). Failed pushes are retried by `retry_retained`, not on a schedule of
  their own; they persist across restarts only with `FileStore` (or your own `StreamStore`).
* Not run against the OpenID conformance suite yet.

## Security

* **Push endpoints (SSRF).** Receivers choose push `endpoint_url`s, so by default
  (`EndpointPolicy::strict()`, used by `TransmitterOptions` and `PushClient::new()`):
  only `https` URLs without credentials are accepted; IP-literal hosts are rejected at stream
  create/update time if they are loopback, private (RFC 1918), link-local (incl. the
  `169.254.169.254` metadata address), CGNAT `100.64/10` (incl. `100.100.100.200`), unique-local
  `fc00::/7` (incl. `fd00:ec2::254`), multicast, unspecified, reserved or documentation addresses
  (IPv4-mapped and NAT64 forms are unwrapped); host names are resolved by a custom resolver at
  *connect time* and every blocked address is dropped, so DNS rebinding cannot reach internal
  targets; redirects are never followed (a 3xx is reported as a failure and nothing is sent to the
  redirect target); proxies from the environment are ignored; connect and request timeout is 5 s.
  `EndpointPolicy::allow_local_development()` is an explicit opt-in that allows `http://` and
  private targets; the examples and the end-to-end test use it. Use it only on trusted networks.
* **Verification rate limit.** `min_verification_interval` defaults to 60 s; faster requests get 429.
* **Slow receivers.** `publish` pushes to all streams concurrently, so one slow or hanging receiver
  costs at most one timeout (5 s per attempt) and does not delay the others.
* **Receiver authentication errors.** The push receiver router answers a missing or wrong
  `Authorization` header with `400` and `{"err": "authentication_failed", ...}`. RFC 8935 Section 3
  defers to standard HTTP authentication (RFC 7235, which would allow 401), but Section 2.3 and
  Figure 4 report a credential failure ("Access token has expired.") as 400 `authentication_failed`;
  we follow the RFC's own example so transmitters always get a machine-readable SET error code.
  The transmitter's management and poll endpoints keep `401` for missing/invalid credentials, as
  required by SSF 1.0 Tables 1-10.
* **Response size limits.** Every HTTP response is read chunk by chunk with a limit, so a hostile
  or broken peer cannot exhaust memory with a huge or endless (chunked) body: configuration, JWKS
  and stream management responses up to `client::MAX_RESPONSE_BYTES` (4 MiB), poll responses up
  to `poll::DEFAULT_MAX_POLL_RESPONSE_BYTES` (16 MiB, change with
  `PollClient::with_max_response_bytes`); a larger body fails at once with a transport error.
  Error bodies are cut without being read further (500 bytes for `ClientError::Status`, 64 KiB
  for a push receiver's 400 answer). The axum routers keep axum's default 2 MB request body limit.
* Test keys in `tests/keys/` are public throw-away keys.

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
python scripts/extract_vectors.py <dir-with-spec-html-and-rfc-txt> tests/vectors rfc   # re-extract vectors
```

The keys in `tests/keys/` are test-only and must never be used in production.

## License

MIT, see [LICENSE](LICENSE). Spec examples in `tests/vectors/` are reproduced under the OpenID
Foundation and IETF Trust licences for implementers (see `tests/vectors/README.md`).
