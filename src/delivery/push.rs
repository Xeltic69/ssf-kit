//! RFC 8935 push delivery client (transmitter side).

use std::time::Duration;

use std::net::SocketAddr;
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use super::{EndpointPolicy, PushError, SetErrorResponse};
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

/// DNS resolver that drops addresses the [`EndpointPolicy`] forbids, so a host name
/// cannot be (re)bound to an internal address between configuration and connect time.
#[derive(Debug, Clone)]
struct PolicyResolver {
    policy: EndpointPolicy,
}

impl Resolve for PolicyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let allowed: Vec<SocketAddr> = addrs.into_iter().filter(|a| policy.ip_allowed(a.ip())).collect();
            if allowed.is_empty() {
                return Err(format!("{host} resolves only to blocked (non-public) addresses").into());
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

/// HTTP client that POSTs SETs to a receiver's push endpoint.
///
/// Safe by default: [`EndpointPolicy::strict`] (https, public addresses only, checked
/// after DNS resolution), redirects disabled, 5 second timeout.
#[derive(Debug, Clone)]
pub struct PushClient {
    http: reqwest::Client,
    policy: EndpointPolicy,
}

impl Default for PushClient {
    fn default() -> Self {
        Self::new()
    }
}

impl PushClient {
    /// Client with [`EndpointPolicy::strict`].
    pub fn new() -> Self {
        Self::with_policy(EndpointPolicy::strict())
    }

    /// Client with a custom endpoint policy (e.g.
    /// [`EndpointPolicy::allow_local_development`] for local testing).
    pub fn with_policy(policy: EndpointPolicy) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(PolicyResolver { policy }))
            .user_agent(concat!("ssf-kit/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("reqwest client builds");
        PushClient { http, policy }
    }

    /// The endpoint policy in use.
    pub fn policy(&self) -> EndpointPolicy {
        self.policy
    }

    /// Deliver one SET (RFC 8935 2.1). Success is HTTP 202.
    /// The endpoint must pass the [`EndpointPolicy`]; redirects are not followed
    /// (a 3xx answer is reported as [`PushError::Http`]).
    pub async fn push(
        &self,
        endpoint: &str,
        authorization: Option<&str>,
        set: &str,
    ) -> Result<(), PushError> {
        let url = self.policy.check_url(endpoint).map_err(PushError::Blocked)?;
        let mut req = self
            .http
            .post(url)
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
            .map_err(|e| PushError::Transport(error_chain(&e)))?;
        let status = resp.status().as_u16();
        match status {
            202 => Ok(()),
            400 => {
                // RFC 8935 2.3 error bodies are small JSON objects; read no more than
                // 64 KiB of whatever a (possibly hostile) receiver sends.
                let body = crate::http_body::read_prefix(resp, 64 * 1024).await;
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

/// Error message including all sources (reqwest hides the resolver message otherwise).
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut src = e.source();
    while let Some(c) = src {
        s.push_str(": ");
        s.push_str(&c.to_string());
        src = c.source();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn strict_client_blocks_before_sending() {
        let c = PushClient::new();
        for ep in [
            "http://rp.example.com/e",
            "https://127.0.0.1/e",
            "https://169.254.169.254/e",
        ] {
            assert!(
                matches!(c.push(ep, None, "x").await, Err(PushError::Blocked(_))),
                "{ep}"
            );
        }
    }

    #[tokio::test]
    async fn resolver_blocks_names_resolving_to_loopback() {
        // `localhost` passes the URL check (it is a name) but resolves to loopback:
        // the connect-time resolver must refuse it (DNS rebinding protection).
        let err = PushClient::new()
            .push("https://localhost:9/e", None, "x")
            .await
            .unwrap_err();
        match err {
            PushError::Transport(m) => assert!(m.contains("blocked"), "{m}"),
            other => panic!("unexpected {other:?}"),
        }
    }
}
