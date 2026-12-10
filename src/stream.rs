//! Stream management API models (SSF 1.0 Section 8).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub use crate::event::StreamState;
use crate::set::Audience;
use crate::subject::SubjectId;

/// Delivery configuration (SSF 1.0 6.1): `method` plus method-specific members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// `urn:ietf:rfc:8935` (push) or `urn:ietf:rfc:8936` (poll).
    pub method: String,
    /// Push: receiver URL. Poll: transmitter URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    /// Push only: value of the `Authorization` header the transmitter must send.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_header: Option<String>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl Delivery {
    /// Push delivery to `endpoint_url`.
    pub fn push(endpoint_url: impl Into<String>, authorization_header: Option<String>) -> Self {
        Delivery {
            method: crate::config::DELIVERY_PUSH.into(),
            endpoint_url: Some(endpoint_url.into()),
            authorization_header,
            extra: Map::new(),
        }
    }

    /// Poll delivery (the transmitter fills in `endpoint_url`).
    pub fn poll() -> Self {
        Delivery {
            method: crate::config::DELIVERY_POLL.into(),
            endpoint_url: None,
            authorization_header: None,
            extra: Map::new(),
        }
    }

    pub fn is_push(&self) -> bool {
        self.method == crate::config::DELIVERY_PUSH
    }

    pub fn is_poll(&self) -> bool {
        self.method == crate::config::DELIVERY_POLL
    }
}

/// Stream configuration as returned by the transmitter (SSF 1.0 8.1.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamConfiguration {
    pub stream_id: String,
    pub iss: String,
    pub aud: Audience,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_requested: Option<Vec<String>>,
    pub events_delivered: Vec<String>,
    pub delivery: Delivery,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_verification_interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inactivity_timeout: Option<u64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Body of create (POST), update (PATCH) and replace (PUT) requests (SSF 1.0
/// 8.1.1.1, 8.1.1.3, 8.1.1.4). Receiver-supplied members plus optional
/// transmitter-supplied members that, if present, must match the stored values.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StreamConfigRequest {
    /// Required for PATCH and PUT; absent on create.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_requested: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Delivery>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub events_delivered: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_verification_interval: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inactivity_timeout: Option<u64>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Stream status (SSF 1.0 8.1.2): response of GET and body/response of POST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamStatus {
    pub stream_id: String,
    pub status: StreamState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Add subject request (SSF 1.0 8.1.3.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AddSubjectRequest {
    pub stream_id: String,
    pub subject: SubjectId,
    /// If omitted, transmitters SHOULD assume the subject was verified.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verified: Option<bool>,
}

/// Remove subject request (SSF 1.0 8.1.3.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoveSubjectRequest {
    pub stream_id: String,
    pub subject: SubjectId,
}

/// Verification request (SSF 1.0 8.1.4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationRequest {
    pub stream_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}
