//! SET delivery: push (RFC 8935) and poll (RFC 8936) models, receiver-side
//! handling, and (with the `client` feature) HTTP clients.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc::UnboundedSender;

pub use policy::EndpointPolicy;

use crate::event::SecEvent;
use crate::set::{SET_MEDIA_TYPE, SetVerifier, VerifiedSet};

pub mod policy;
#[cfg(feature = "client")]
pub mod poll;
#[cfg(feature = "client")]
pub mod push;

string_enum!(
    /// Security Event Token error codes (RFC 8935 Section 2.4 / RFC 8936 Section 2.4.4),
    /// plus `invalid_state` registered by SSF 1.0 Section 11.
    SetErrorCode {
        InvalidRequest => "invalid_request",
        InvalidKey => "invalid_key",
        InvalidIssuer => "invalid_issuer",
        InvalidAudience => "invalid_audience",
        AuthenticationFailed => "authentication_failed",
        AccessDenied => "access_denied",
        InvalidState => "invalid_state",
    }
);

/// Error body for push failures (RFC 8935 2.3) and `setErrs` entries (RFC 8936 2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetErrorResponse {
    pub err: SetErrorCode,
    pub description: String,
}

impl SetErrorResponse {
    pub fn new(err: SetErrorCode, description: impl Into<String>) -> Self {
        SetErrorResponse {
            err,
            description: description.into(),
        }
    }
}

/// RFC 8936 Section 2.2 poll request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_events: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_immediately: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ack: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_errs: Option<BTreeMap<String, SetErrorResponse>>,
}

/// RFC 8936 Section 2.3 poll response.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PollResponse {
    /// `jti` -> compact SET.
    #[serde(default)]
    pub sets: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub more_available: Option<bool>,
}

/// Bounded in-memory set of recently seen `jti` values for duplicate detection
/// (RFC 8936 2.4: transmitters MAY redeliver; recipients SHOULD accept repeats).
#[derive(Debug)]
pub struct JtiCache {
    cap: usize,
    inner: Mutex<(HashSet<String>, VecDeque<String>)>,
}

impl JtiCache {
    pub fn new(capacity: usize) -> Self {
        JtiCache {
            cap: capacity.max(1),
            inner: Mutex::new((HashSet::new(), VecDeque::new())),
        }
    }

    /// Record `jti`; returns `true` if it was already seen.
    pub fn check_and_insert(&self, jti: &str) -> bool {
        let mut g = self.inner.lock().expect("jti cache poisoned");
        if g.0.contains(jti) {
            return true;
        }
        g.0.insert(jti.to_string());
        g.1.push_back(jti.to_string());
        while g.1.len() > self.cap {
            if let Some(old) = g.1.pop_front() {
                g.0.remove(&old);
            }
        }
        false
    }
}

/// Result of handling one push request.
#[derive(Debug)]
pub struct PushOutcome {
    /// HTTP status to return: 202 on success, 400 on SET errors.
    pub status: u16,
    /// JSON error body for 400 responses.
    pub error: Option<SetErrorResponse>,
    /// The verified SET (on success).
    pub set: Option<VerifiedSet>,
    /// Whether this `jti` was already received before.
    pub duplicate: bool,
}

/// A SET or push request that a [`SetReceiver`] rejected, as sent to the channel given
/// to [`SetReceiver::with_rejection_sink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedSet {
    /// The SET's `jti` when the token could be decoded (unverified, for logging only),
    /// or the poll response member name for a poll member/`jti` mismatch.
    pub jti: Option<String>,
    /// The error reported to the transmitter (RFC 8935 Section 2.3 / RFC 8936 `setErrs`).
    pub error: SetErrorResponse,
}

/// Receiver-side SET processing shared by push and poll delivery: SET verification,
/// SSF verification-event `state` check (SSF 1.0 8.1.4.1), duplicate detection, and
/// forwarding of accepted SETs (and, optionally, rejections) to channels.
#[derive(Debug)]
pub struct SetReceiver {
    verifier: SetVerifier,
    seen: JtiCache,
    expected_states: Mutex<HashSet<String>>,
    sink: Option<UnboundedSender<VerifiedSet>>,
    rejections: Option<UnboundedSender<RejectedSet>>,
}

impl SetReceiver {
    pub fn new(verifier: SetVerifier) -> Self {
        SetReceiver {
            verifier,
            seen: JtiCache::new(10_000),
            expected_states: Mutex::new(HashSet::new()),
            sink: None,
            rejections: None,
        }
    }

    /// Forward every accepted, non-duplicate SET to this channel.
    pub fn with_sink(mut self, sink: UnboundedSender<VerifiedSet>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// Report every rejection to this channel: SETs that fail verification or the
    /// verification `state` check, push requests with a wrong `Content-Type`, a
    /// non-UTF-8 body or (with [`crate::axum::receiver_router`]) a wrong `Authorization`
    /// header, and poll response members whose name is not the SET's `jti`. Use it to
    /// log why a transmitter's SETs are not accepted; the transmitter gets the same
    /// error in the HTTP response or in the next poll's `setErrs`.
    pub fn with_rejection_sink(mut self, sink: UnboundedSender<RejectedSet>) -> Self {
        self.rejections = Some(sink);
        self
    }

    /// Send a rejection to the rejection sink, if any.
    pub(crate) fn report_rejection(&self, jti: Option<String>, error: &SetErrorResponse) {
        if let Some(tx) = &self.rejections {
            let _ = tx.send(RejectedSet {
                jti,
                error: error.clone(),
            });
        }
    }

    /// The verifier in use.
    pub fn verifier(&self) -> &SetVerifier {
        &self.verifier
    }

    /// Register a `state` value sent in a verification request (SSF 1.0 8.1.4.2).
    pub fn expect_verification_state(&self, state: impl Into<String>) {
        self.expected_states
            .lock()
            .expect("state set poisoned")
            .insert(state.into());
    }

    /// Verify and accept one SET. Returns the SET and whether it is a duplicate,
    /// or the RFC 8935/8936 error to report to the transmitter.
    pub fn accept(&self, token: &str) -> Result<(VerifiedSet, bool), SetErrorResponse> {
        self.accept_inner(token).inspect_err(|e| {
            let jti = crate::set::decode_unverified(token)
                .ok()
                .and_then(|(_, c)| c.get("jti").and_then(Value::as_str).map(str::to_string));
            self.report_rejection(jti, e);
        })
    }

    fn accept_inner(&self, token: &str) -> Result<(VerifiedSet, bool), SetErrorResponse> {
        let set = self
            .verifier
            .verify(token)
            .map_err(|e| SetErrorResponse::new(e.error_code(), e.to_string()))?;
        if let Ok(SecEvent::Verification(v)) = set.claims.event()
            && let Some(state) = v.state
        {
            let known = self
                .expected_states
                .lock()
                .expect("state set poisoned")
                .remove(&state);
            if !known {
                return Err(SetErrorResponse::new(
                    SetErrorCode::InvalidState,
                    "verification state does not match any outstanding request",
                ));
            }
        }
        let duplicate = self.seen.check_and_insert(set.jti());
        if !duplicate && let Some(sink) = &self.sink {
            let _ = sink.send(set.clone());
        }
        Ok((set, duplicate))
    }

    /// Handle an RFC 8935 push request. `content_type` is the request `Content-Type`.
    pub fn handle_push(&self, content_type: Option<&str>, body: &[u8]) -> PushOutcome {
        let reject = |error: SetErrorResponse| {
            self.report_rejection(None, &error);
            PushOutcome {
                status: 400,
                error: Some(error),
                set: None,
                duplicate: false,
            }
        };
        let ct_ok = content_type
            .map(|c| {
                c.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case(SET_MEDIA_TYPE)
            })
            .unwrap_or(false);
        if !ct_ok {
            return reject(SetErrorResponse::new(
                SetErrorCode::InvalidRequest,
                format!("Content-Type must be {SET_MEDIA_TYPE}"),
            ));
        }
        let Ok(token) = std::str::from_utf8(body) else {
            return reject(SetErrorResponse::new(
                SetErrorCode::InvalidRequest,
                "body is not UTF-8",
            ));
        };
        match self.accept(token) {
            Ok((set, duplicate)) => PushOutcome {
                status: 202,
                error: None,
                set: Some(set),
                duplicate,
            },
            // Already reported to the rejection sink by `accept`.
            Err(e) => PushOutcome {
                status: 400,
                error: Some(e),
                set: None,
                duplicate: false,
            },
        }
    }
}

/// Push delivery failure (transmitter side).
#[derive(Debug, Clone, thiserror::Error)]
pub enum PushError {
    /// The receiver answered 400 with an RFC 8935 error body.
    #[error("SET rejected: {} ({})", .0.err, .0.description)]
    Rejected(SetErrorResponse),
    /// Any other non-202 HTTP status.
    #[error("HTTP status {0}")]
    Http(u16),
    /// Network or TLS failure.
    #[error("transport error: {0}")]
    Transport(String),
    /// The endpoint is not allowed by the [`EndpointPolicy`] (nothing was sent).
    #[error("endpoint blocked by policy: {0}")]
    Blocked(String),
}

impl PushError {
    /// Whether a retry may succeed. RFC 8935 Section 4: SET errors such as
    /// `invalid_request` are unlikely to succeed on retry; transport errors, 5xx,
    /// 408 and 429 are treated as transient.
    pub fn is_retryable(&self) -> bool {
        match self {
            PushError::Rejected(_) | PushError::Blocked(_) => false,
            PushError::Http(s) => *s >= 500 || *s == 408 || *s == 429,
            PushError::Transport(_) => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::set::{SetBuilder, SetSigner};
    use crate::subject::SubjectId;

    fn receiver() -> (SetReceiver, SetSigner) {
        let v = SetVerifier::new("https://tr")
            .with_audience(["rp"])
            .with_hs256(b"k")
            .unwrap();
        (SetReceiver::new(v), SetSigner::hs256(b"k", None).unwrap())
    }

    fn token(s: &SetSigner, ev: &SecEvent) -> String {
        let c = SetBuilder::new("https://tr")
            .audience("rp")
            .subject(SubjectId::opaque("stream-1"))
            .event(ev)
            .build();
        s.sign(&c).unwrap()
    }

    #[test]
    fn push_accepts_and_flags_duplicates() {
        let (r, s) = receiver();
        let t = token(&s, &SecEvent::session_revoked(None));
        let o = r.handle_push(Some("application/secevent+jwt"), t.as_bytes());
        assert_eq!((o.status, o.duplicate), (202, false));
        let o = r.handle_push(Some("application/secevent+jwt"), t.as_bytes());
        assert_eq!((o.status, o.duplicate), (202, true));
        let o = r.handle_push(Some("application/json"), t.as_bytes());
        assert_eq!(o.status, 400);
        assert_eq!(o.error.unwrap().err, SetErrorCode::InvalidRequest);
    }

    #[test]
    fn verification_state_is_checked() {
        let (r, s) = receiver();
        let ev = |st: &str| {
            SecEvent::Verification(crate::event::Verification {
                state: Some(st.into()),
                ..Default::default()
            })
        };
        let e = r.accept(&token(&s, &ev("abc"))).unwrap_err();
        assert_eq!(e.err, SetErrorCode::InvalidState);
        r.expect_verification_state("abc");
        assert!(r.accept(&token(&s, &ev("abc"))).is_ok());
    }

    #[test]
    fn rejections_are_reported_once_with_jti() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let (r, _) = receiver();
        let r = r.with_rejection_sink(tx);
        // Signed with the wrong key: decodable, so the jti is reported.
        let other = SetSigner::hs256(b"other", None).unwrap();
        let t = token(&other, &SecEvent::session_revoked(None));
        let jti = crate::set::decode_unverified(&t).unwrap().1["jti"]
            .as_str()
            .unwrap()
            .to_string();
        let o = r.handle_push(Some("application/secevent+jwt"), t.as_bytes());
        assert_eq!(o.status, 400);
        let got = rx.try_recv().unwrap();
        assert_eq!(got.jti.as_deref(), Some(jti.as_str()));
        assert_eq!(got.error, o.error.unwrap());
        assert!(rx.try_recv().is_err(), "reported exactly once");
        // Wrong content type: no token to decode.
        let o = r.handle_push(Some("text/plain"), t.as_bytes());
        assert_eq!(o.status, 400);
        let got = rx.try_recv().unwrap();
        assert_eq!(got.jti, None);
        assert_eq!(got.error.err, SetErrorCode::InvalidRequest);
        // Garbage token through `accept`.
        assert!(r.accept("not-a-jwt").is_err());
        assert_eq!(rx.try_recv().unwrap().jti, None);
        // Accepted SETs are not reported.
        let (_, s) = receiver();
        let ok = token(&s, &SecEvent::session_revoked(None));
        assert!(r.accept(&ok).is_ok());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn retry_classification() {
        assert!(PushError::Http(503).is_retryable());
        assert!(!PushError::Http(404).is_retryable());
        assert!(!PushError::Rejected(SetErrorResponse::new(SetErrorCode::InvalidKey, "x")).is_retryable());
    }
}
