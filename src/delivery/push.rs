//! RFC 8935 push delivery client (transmitter side).

use std::time::Duration;

use super::{PushError, SetErrorResponse};
use crate::set::SET_MEDIA_TYPE;
use crate::transmitter::{BoxFuture, SetPusher};

/// Retry policy for [`PushClient::push_with_retry`].
#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    /// Total attempts including the first one.
    pub max_attempts: u32,
    /// Delay before the first retry; doubled after each attempt.
    pub initial_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(200),
        }
    }
}

/// HTTP client that POSTs SETs to a receiver's push endpoint.
#[derive(Debug, Clone)]
pub struct PushClient {
    http: reqwest::Client,
}

impl Default for PushClient {
    fn default() -> Self {
        Self::new()
    }
}

impl PushClient {
    /// Client with a 30 second timeout.
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(concat!("ssf-kit/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client builds");
        PushClient { http }
    }

    /// Use a preconfigured reqwest client.
    pub fn with_client(http: reqwest::Client) -> Self {
        PushClient { http }
    }

    /// Deliver one SET (RFC 8935 2.1). Success is HTTP 202.
    pub async fn push(
        &self,
        endpoint: &str,
        authorization: Option<&str>,
        set: &str,
    ) -> Result<(), PushError> {
        let mut req = self
            .http
            .post(endpoint)
            .header(reqwest::header::CONTENT_TYPE, SET_MEDIA_TYPE)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::ACCEPT_LANGUAGE, "en")
            .body(set.to_string());
        if let Some(a) = authorization {
            req = req.header(reqwest::header::AUTHORIZATION, a);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| PushError::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        match status {
            202 => Ok(()),
            400 => {
                let body = resp.bytes().await.unwrap_or_default();
                match serde_json::from_slice::<SetErrorResponse>(&body) {
                    Ok(e) => Err(PushError::Rejected(e)),
                    Err(_) => Err(PushError::Http(400)),
                }
            }
            s => Err(PushError::Http(s)),
        }
    }

    /// Deliver with exponential backoff on retryable failures.
    pub async fn push_with_retry(
        &self,
        endpoint: &str,
        authorization: Option<&str>,
        set: &str,
        policy: RetryPolicy,
    ) -> Result<(), PushError> {
        let mut delay = policy.initial_backoff;
        let mut attempt = 1;
        loop {
            match self.push(endpoint, authorization, set).await {
                Err(e) if e.is_retryable() && attempt < policy.max_attempts => {
                    tokio::time::sleep(delay).await;
                    delay *= 2;
                    attempt += 1;
                }
                other => return other,
            }
        }
    }
}

impl SetPusher for PushClient {
    fn push<'a>(
        &'a self,
        endpoint: &'a str,
        authorization: Option<&'a str>,
        set: &'a str,
    ) -> BoxFuture<'a, Result<(), PushError>> {
        Box::pin(self.push_with_retry(endpoint, authorization, set, RetryPolicy::default()))
    }
}
