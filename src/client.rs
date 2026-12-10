//! Receiver-side HTTP client for a transmitter: configuration discovery
//! (SSF 1.0 Section 7.2), JWKS retrieval and the stream management API (Section 8).

use std::time::Duration;

use jsonwebtoken::jwk::JwkSet;
use reqwest::{Method, StatusCode};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{
    Finding, TransmitterConfiguration, ValidationOptions, WELL_KNOWN_RISC, WELL_KNOWN_SSF, well_known_url,
};
use crate::stream::{
    AddSubjectRequest, RemoveSubjectRequest, StreamConfigRequest, StreamConfiguration, StreamStatus,
    VerificationRequest,
};

/// Client errors.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("invalid URL: {0}")]
    Url(String),
    #[error("transport error: {0}")]
    Transport(String),
    #[error("HTTP {status}: {body}")]
    Status { status: u16, body: String },
    #[error("invalid JSON: {0}")]
    Decode(String),
    #[error("transmitter configuration failed validation: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    InvalidConfiguration(Vec<Finding>),
    #[error("stream `iss` {got:?} does not match the issuer {expected:?}")]
    IssuerMismatch { got: String, expected: String },
    #[error("transmitter does not advertise `{0}`")]
    MissingEndpoint(&'static str),
    /// 202: request accepted but not yet processed (SSF 1.0 Tables 3, 4, 7).
    #[error("request accepted but not processed yet (202); retry later")]
    Pending,
}

/// Largest response body accepted from a transmitter's configuration, JWKS and stream
/// management endpoints (4 MiB). Larger or endless responses fail with
/// [`ClientError::Transport`] instead of exhausting memory. Error bodies are cut to the
/// first 500 bytes without reading the rest.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Bytes of a non-success response kept for [`ClientError::Status`].
const ERROR_BODY_BYTES: usize = 500;

/// Read a success body as UTF-8 text, bounded by [`MAX_RESPONSE_BYTES`].
async fn read_text(resp: reqwest::Response) -> Result<String, ClientError> {
    let bytes = crate::http_body::read_limited(resp, MAX_RESPONSE_BYTES)
        .await
        .map_err(|e| ClientError::Transport(e.to_string()))?;
    String::from_utf8(bytes).map_err(|e| ClientError::Decode(format!("response is not UTF-8: {e}")))
}

/// First bytes of an error body, for messages only.
async fn read_error_body(resp: reqwest::Response) -> String {
    let bytes = crate::http_body::read_prefix(resp, ERROR_BODY_BYTES).await;
    String::from_utf8_lossy(&bytes).into_owned()
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(concat!("ssf-kit/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("reqwest client builds")
}

/// Result of [`fetch_configuration`].
#[derive(Debug, Clone)]
pub struct FetchedConfiguration {
    /// URL the document was fetched from.
    pub url: String,
    /// `Content-Type` of the response.
    pub content_type: Option<String>,
    /// The raw JSON.
    pub raw: serde_json::Value,
    pub config: TransmitterConfiguration,
    /// Validation findings (errors and warnings).
    pub findings: Vec<Finding>,
}

/// Fetch `/.well-known/ssf-configuration` for `issuer` (or the legacy
/// `risc-configuration` if `risc` is true), parse and validate it. Does not fail on
/// validation errors: inspect `findings`.
pub async fn fetch_configuration(
    issuer: &str,
    risc: bool,
    opts: &ValidationOptions,
) -> Result<FetchedConfiguration, ClientError> {
    let suffix = if risc { WELL_KNOWN_RISC } else { WELL_KNOWN_SSF };
    let url = well_known_url(issuer, suffix).map_err(|e| ClientError::Url(e.to_string()))?;
    let resp = http_client()
        .get(url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| ClientError::Transport(e.to_string()))?;
    let status = resp.status();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if status != StatusCode::OK {
        return Err(ClientError::Status {
            status: status.as_u16(),
            body: read_error_body(resp).await,
        });
    }
    let body = read_text(resp).await?;
    let raw: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| ClientError::Decode(e.to_string()))?;
    let config: TransmitterConfiguration =
        serde_json::from_value(raw.clone()).map_err(|e| ClientError::Decode(e.to_string()))?;
    let mut findings = config.validate(Some(issuer), opts);
    if !content_type.as_deref().is_some_and(|c| {
        c.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("application/json")
    }) {
        findings.push(Finding {
            error: true,
            message: format!("response Content-Type must be application/json, got {content_type:?}"),
        });
    }
    Ok(FetchedConfiguration {
        url: url.to_string(),
        content_type,
        raw,
        config,
        findings,
    })
}

/// Fetch a JWK Set (e.g. from `jwks_uri`).
pub async fn fetch_jwks(jwks_uri: &str) -> Result<JwkSet, ClientError> {
    let resp = http_client()
        .get(jwks_uri)
        .send()
        .await
        .map_err(|e| ClientError::Transport(e.to_string()))?;
    if resp.status() != StatusCode::OK {
        return Err(ClientError::Status {
            status: resp.status().as_u16(),
            body: String::new(),
        });
    }
    let body = read_text(resp).await?;
    serde_json::from_str(&body).map_err(|e| ClientError::Decode(e.to_string()))
}

/// Stream management client used by a receiver.
#[derive(Debug, Clone)]
pub struct TransmitterClient {
    http: reqwest::Client,
    config: TransmitterConfiguration,
    authorization: Option<String>,
}

impl TransmitterClient {
    /// Discover and validate the transmitter configuration (any validation error aborts,
    /// SSF 1.0 7.2.4). `authorization` is the full `Authorization` header value.
    pub async fn discover(
        issuer: &str,
        authorization: Option<String>,
        opts: &ValidationOptions,
    ) -> Result<Self, ClientError> {
        let fetched = fetch_configuration(issuer, false, opts).await?;
        let errors: Vec<Finding> = fetched.findings.into_iter().filter(|f| f.error).collect();
        if !errors.is_empty() {
            return Err(ClientError::InvalidConfiguration(errors));
        }
        Ok(Self::from_configuration(fetched.config, authorization))
    }

    /// Use an already validated configuration.
    pub fn from_configuration(config: TransmitterConfiguration, authorization: Option<String>) -> Self {
        TransmitterClient {
            http: http_client(),
            config,
            authorization,
        }
    }

    pub fn configuration(&self) -> &TransmitterConfiguration {
        &self.config
    }

    /// Fetch the transmitter's JWKS.
    pub async fn jwks(&self) -> Result<JwkSet, ClientError> {
        let uri = self
            .config
            .jwks_uri
            .as_deref()
            .ok_or(ClientError::MissingEndpoint("jwks_uri"))?;
        fetch_jwks(uri).await
    }

    async fn call<B: Serialize, T: DeserializeOwned>(
        &self,
        method: Method,
        endpoint: Option<&String>,
        name: &'static str,
        query: Option<&str>,
        body: Option<&B>,
    ) -> Result<Option<T>, ClientError> {
        let url = endpoint.ok_or(ClientError::MissingEndpoint(name))?;
        let mut req = self
            .http
            .request(method, url)
            .header(reqwest::header::ACCEPT, "application/json");
        if let Some(id) = query {
            req = req.query(&[("stream_id", id)]);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        if let Some(a) = &self.authorization {
            req = req.header(reqwest::header::AUTHORIZATION, a);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ClientError::Transport(e.to_string()))?;
        let status = resp.status();
        if status == StatusCode::ACCEPTED {
            return Err(ClientError::Pending);
        }
        if !status.is_success() {
            return Err(ClientError::Status {
                status: status.as_u16(),
                body: read_error_body(resp).await,
            });
        }
        let text = read_text(resp).await?;
        if text.trim().is_empty() {
            return Ok(None);
        }
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| ClientError::Decode(e.to_string()))
    }

    fn check_iss(&self, c: StreamConfiguration) -> Result<StreamConfiguration, ClientError> {
        // SSF 1.0 8.1.1.x: the receiver MUST check that `iss` matches the issuer.
        if c.iss != self.config.issuer {
            return Err(ClientError::IssuerMismatch {
                got: c.iss,
                expected: self.config.issuer.clone(),
            });
        }
        Ok(c)
    }

    fn need<T>(v: Option<T>) -> Result<T, ClientError> {
        v.ok_or_else(|| ClientError::Decode("empty response body".into()))
    }

    /// Create a stream (POST configuration endpoint).
    pub async fn create_stream(&self, req: &StreamConfigRequest) -> Result<StreamConfiguration, ClientError> {
        let c = self
            .call(
                Method::POST,
                self.config.configuration_endpoint.as_ref(),
                "configuration_endpoint",
                None,
                Some(req),
            )
            .await?;
        self.check_iss(Self::need(c)?)
    }

    /// Read one stream.
    pub async fn get_stream(&self, stream_id: &str) -> Result<StreamConfiguration, ClientError> {
        let c = self
            .call::<(), _>(
                Method::GET,
                self.config.configuration_endpoint.as_ref(),
                "configuration_endpoint",
                Some(stream_id),
                None,
            )
            .await?;
        self.check_iss(Self::need(c)?)
    }

    /// List all streams of this receiver.
    pub async fn list_streams(&self) -> Result<Vec<StreamConfiguration>, ClientError> {
        let v: Vec<StreamConfiguration> = Self::need(
            self.call::<(), _>(
                Method::GET,
                self.config.configuration_endpoint.as_ref(),
                "configuration_endpoint",
                None,
                None,
            )
            .await?,
        )?;
        v.into_iter().map(|c| self.check_iss(c)).collect()
    }

    /// Update (PATCH) a stream.
    pub async fn update_stream(&self, req: &StreamConfigRequest) -> Result<StreamConfiguration, ClientError> {
        let c = self
            .call(
                Method::PATCH,
                self.config.configuration_endpoint.as_ref(),
                "configuration_endpoint",
                None,
                Some(req),
            )
            .await?;
        self.check_iss(Self::need(c)?)
    }

    /// Replace (PUT) a stream.
    pub async fn replace_stream(
        &self,
        req: &StreamConfigRequest,
    ) -> Result<StreamConfiguration, ClientError> {
        let c = self
            .call(
                Method::PUT,
                self.config.configuration_endpoint.as_ref(),
                "configuration_endpoint",
                None,
                Some(req),
            )
            .await?;
        self.check_iss(Self::need(c)?)
    }

    /// Delete a stream.
    pub async fn delete_stream(&self, stream_id: &str) -> Result<(), ClientError> {
        self.call::<(), serde_json::Value>(
            Method::DELETE,
            self.config.configuration_endpoint.as_ref(),
            "configuration_endpoint",
            Some(stream_id),
            None,
        )
        .await?;
        Ok(())
    }

    /// Read stream status.
    pub async fn get_status(&self, stream_id: &str) -> Result<StreamStatus, ClientError> {
        Self::need(
            self.call::<(), _>(
                Method::GET,
                self.config.status_endpoint.as_ref(),
                "status_endpoint",
                Some(stream_id),
                None,
            )
            .await?,
        )
    }

    /// Update stream status.
    pub async fn update_status(&self, req: &StreamStatus) -> Result<StreamStatus, ClientError> {
        Self::need(
            self.call(
                Method::POST,
                self.config.status_endpoint.as_ref(),
                "status_endpoint",
                None,
                Some(req),
            )
            .await?,
        )
    }

    /// Add a subject.
    pub async fn add_subject(&self, req: &AddSubjectRequest) -> Result<(), ClientError> {
        self.call::<_, serde_json::Value>(
            Method::POST,
            self.config.add_subject_endpoint.as_ref(),
            "add_subject_endpoint",
            None,
            Some(req),
        )
        .await?;
        Ok(())
    }

    /// Remove a subject.
    pub async fn remove_subject(&self, req: &RemoveSubjectRequest) -> Result<(), ClientError> {
        self.call::<_, serde_json::Value>(
            Method::POST,
            self.config.remove_subject_endpoint.as_ref(),
            "remove_subject_endpoint",
            None,
            Some(req),
        )
        .await?;
        Ok(())
    }

    /// Request a verification event.
    pub async fn request_verification(&self, req: &VerificationRequest) -> Result<(), ClientError> {
        self.call::<_, serde_json::Value>(
            Method::POST,
            self.config.verification_endpoint.as_ref(),
            "verification_endpoint",
            None,
            Some(req),
        )
        .await?;
        Ok(())
    }
}
