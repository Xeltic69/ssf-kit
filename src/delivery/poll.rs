//! RFC 8936 poll delivery client (receiver side).

use std::collections::BTreeMap;
use std::time::Duration;

use super::{PollRequest, PollResponse, SetErrorCode, SetErrorResponse, SetReceiver};
use crate::set::VerifiedSet;

/// Poll request failure.
#[derive(Debug, Clone, thiserror::Error)]
pub enum PollError {
    /// Non-200 status. RFC 8936 2.5.1: the body of error responses is undefined.
    #[error("HTTP status {0}")]
    Http(u16),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("invalid poll response: {0}")]
    Decode(String),
}

/// Low-level client for a transmitter's poll endpoint.
#[derive(Debug, Clone)]
pub struct PollClient {
    http: reqwest::Client,
    endpoint: String,
    authorization: Option<String>,
    max_response_bytes: usize,
}

/// Default limit for one poll response body (16 MiB), see
/// [`PollClient::with_max_response_bytes`].
pub const DEFAULT_MAX_POLL_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

impl PollClient {
    /// `authorization` is the full `Authorization` header value, if any.
    pub fn new(endpoint: impl Into<String>, authorization: Option<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .user_agent(concat!("ssf-kit/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client builds");
        PollClient {
            http,
            endpoint: endpoint.into(),
            authorization,
            max_response_bytes: DEFAULT_MAX_POLL_RESPONSE_BYTES,
        }
    }

    /// Limit for one poll response body (default [`DEFAULT_MAX_POLL_RESPONSE_BYTES`]).
    /// A larger or endless response fails with [`PollError::Transport`] instead of
    /// exhausting memory; ask for fewer SETs per poll (`maxEvents`) if real batches
    /// come close to it.
    pub fn with_max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = limit;
        self
    }

    /// Send one poll request (RFC 8936 2.4) and return the response.
    pub async fn poll(&self, req: &PollRequest) -> Result<PollResponse, PollError> {
        let mut r = self
            .http
            .post(&self.endpoint)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(req);
        if let Some(a) = &self.authorization {
            r = r.header(reqwest::header::AUTHORIZATION, a);
        }
        let resp = r.send().await.map_err(|e| PollError::Transport(e.to_string()))?;
        if resp.status().as_u16() != 200 {
            return Err(PollError::Http(resp.status().as_u16()));
        }
        let body = crate::http_body::read_limited(resp, self.max_response_bytes)
            .await
            .map_err(|e| PollError::Transport(e.to_string()))?;
        serde_json::from_slice(&body).map_err(|e| PollError::Decode(e.to_string()))
    }
}

/// One batch returned by [`PollingReceiver::poll`].
#[derive(Debug, Default)]
pub struct PollBatch {
    /// Newly accepted SETs (duplicates are acknowledged but not returned).
    pub sets: Vec<VerifiedSet>,
    /// SETs that failed verification (`jti` -> error); reported on the next poll.
    pub rejected: BTreeMap<String, SetErrorResponse>,
    /// `moreAvailable` from the transmitter.
    pub more_available: bool,
}

/// Stateful poll receiver: verifies returned SETs with a [`SetReceiver`] and
/// acknowledges them (or reports `setErrs`) in the next request.
#[derive(Debug)]
pub struct PollingReceiver {
    client: PollClient,
    receiver: SetReceiver,
    pending_ack: Vec<String>,
    pending_errs: BTreeMap<String, SetErrorResponse>,
}

impl PollingReceiver {
    pub fn new(client: PollClient, receiver: SetReceiver) -> Self {
        PollingReceiver {
            client,
            receiver,
            pending_ack: Vec::new(),
            pending_errs: BTreeMap::new(),
        }
    }

    /// The underlying SET receiver (e.g. to register verification states).
    pub fn receiver(&self) -> &SetReceiver {
        &self.receiver
    }

    fn take_acks(&mut self, req: &mut PollRequest) {
        if !self.pending_ack.is_empty() {
            req.ack = Some(std::mem::take(&mut self.pending_ack));
        }
        if !self.pending_errs.is_empty() {
            req.set_errs = Some(std::mem::take(&mut self.pending_errs));
        }
    }

    /// Combined acknowledge-and-poll request (RFC 8936 2.4.3 / 2.4.4).
    pub async fn poll(
        &mut self,
        max_events: Option<u32>,
        return_immediately: bool,
    ) -> Result<PollBatch, PollError> {
        let mut req = PollRequest {
            max_events,
            return_immediately: Some(return_immediately),
            ..Default::default()
        };
        self.take_acks(&mut req);
        let (ack, errs) = (req.ack.clone(), req.set_errs.clone());
        let resp = match self.client.poll(&req).await {
            Ok(r) => r,
            Err(e) => {
                // Keep acknowledgements for the next attempt.
                self.pending_ack.extend(ack.unwrap_or_default());
                self.pending_errs.extend(errs.unwrap_or_default());
                return Err(e);
            }
        };
        let mut batch = PollBatch {
            more_available: resp.more_available.unwrap_or(false),
            ..Default::default()
        };
        for (jti, token) in resp.sets {
            // RFC 8936 2.3: each member name is the `jti` of the SET. A mismatch would
            // acknowledge a different SET than the one received, so reject it before the
            // SET reaches the duplicate cache.
            if let Some(e) = jti_mismatch(&jti, &token) {
                self.receiver.report_rejection(Some(jti.clone()), &e);
                batch.rejected.insert(jti.clone(), e.clone());
                self.pending_errs.insert(jti, e);
                continue;
            }
            match self.receiver.accept(&token) {
                Ok((set, duplicate)) => {
                    self.pending_ack.push(jti);
                    if !duplicate {
                        batch.sets.push(set);
                    }
                }
                Err(e) => {
                    batch.rejected.insert(jti.clone(), e.clone());
                    self.pending_errs.insert(jti, e);
                }
            }
        }
        Ok(batch)
    }

    /// Acknowledge-only request (RFC 8936 2.4.2): `maxEvents: 0`, `returnImmediately: true`.
    pub async fn flush_acks(&mut self) -> Result<(), PollError> {
        if self.pending_ack.is_empty() && self.pending_errs.is_empty() {
            return Ok(());
        }
        let mut req = PollRequest {
            max_events: Some(0),
            return_immediately: Some(true),
            ..Default::default()
        };
        self.take_acks(&mut req);
        let (ack, errs) = (req.ack.clone(), req.set_errs.clone());
        if let Err(e) = self.client.poll(&req).await {
            self.pending_ack.extend(ack.unwrap_or_default());
            self.pending_errs.extend(errs.unwrap_or_default());
            return Err(e);
        }
        Ok(())
    }
}

/// Error for a poll response member whose name is not the SET's `jti`
/// (RFC 8936 Section 2.3). Undecodable SETs are left to the verifier.
fn jti_mismatch(member: &str, token: &str) -> Option<SetErrorResponse> {
    let (_, claims) = crate::set::decode_unverified(token).ok()?;
    let jti = claims.get("jti").and_then(|v| v.as_str())?;
    (jti != member).then(|| {
        SetErrorResponse::new(
            SetErrorCode::InvalidRequest,
            "poll response member name does not match the SET's jti (RFC 8936 Section 2.3)",
        )
    })
}
