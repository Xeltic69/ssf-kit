//! Typed SSF, CAEP 1.0 and RISC 1.0 event payloads.
//!
//! Every payload struct keeps unknown members in `extra` so that events round-trip
//! byte-for-byte at the JSON value level (SSF 1.0 Section 4.2.3: receivers must
//! ignore fields they do not understand, so we preserve rather than reject them).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::subject::SubjectId;

/// Event type URIs defined by SSF 1.0, CAEP 1.0 and RISC 1.0.
pub mod uri {
    /// SSF 1.0 8.1.4.1
    pub const VERIFICATION: &str = "https://schemas.openid.net/secevent/ssf/event-type/verification";
    /// SSF 1.0 8.1.5
    pub const STREAM_UPDATED: &str = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";

    /// CAEP 1.0 3.1
    pub const SESSION_REVOKED: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    /// CAEP 1.0 3.2
    pub const TOKEN_CLAIMS_CHANGE: &str =
        "https://schemas.openid.net/secevent/caep/event-type/token-claims-change";
    /// CAEP 1.0 3.3
    pub const CREDENTIAL_CHANGE: &str =
        "https://schemas.openid.net/secevent/caep/event-type/credential-change";
    /// CAEP 1.0 3.4
    pub const ASSURANCE_LEVEL_CHANGE: &str =
        "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change";
    /// CAEP 1.0 3.5
    pub const DEVICE_COMPLIANCE_CHANGE: &str =
        "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change";
    /// CAEP 1.0 3.6
    pub const SESSION_ESTABLISHED: &str =
        "https://schemas.openid.net/secevent/caep/event-type/session-established";
    /// CAEP 1.0 3.7
    pub const SESSION_PRESENTED: &str =
        "https://schemas.openid.net/secevent/caep/event-type/session-presented";
    /// CAEP 1.0 3.8
    pub const RISK_LEVEL_CHANGE: &str =
        "https://schemas.openid.net/secevent/caep/event-type/risk-level-change";

    /// RISC 1.0 2.1
    pub const ACCOUNT_CREDENTIAL_CHANGE_REQUIRED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required";
    /// RISC 1.0 2.2
    pub const ACCOUNT_PURGED: &str = "https://schemas.openid.net/secevent/risc/event-type/account-purged";
    /// RISC 1.0 2.3
    pub const ACCOUNT_DISABLED: &str = "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
    /// RISC 1.0 2.4
    pub const ACCOUNT_ENABLED: &str = "https://schemas.openid.net/secevent/risc/event-type/account-enabled";
    /// RISC 1.0 2.5
    pub const IDENTIFIER_CHANGED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/identifier-changed";
    /// RISC 1.0 2.6
    pub const IDENTIFIER_RECYCLED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/identifier-recycled";
    /// RISC 1.0 2.7
    pub const CREDENTIAL_COMPROMISE: &str =
        "https://schemas.openid.net/secevent/risc/event-type/credential-compromise";
    /// RISC 1.0 2.8.1
    pub const OPT_IN: &str = "https://schemas.openid.net/secevent/risc/event-type/opt-in";
    /// RISC 1.0 2.8.2
    pub const OPT_OUT_INITIATED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/opt-out-initiated";
    /// RISC 1.0 2.8.3
    pub const OPT_OUT_CANCELLED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/opt-out-cancelled";
    /// RISC 1.0 2.8.4
    pub const OPT_OUT_EFFECTIVE: &str =
        "https://schemas.openid.net/secevent/risc/event-type/opt-out-effective";
    /// RISC 1.0 2.9
    pub const RECOVERY_ACTIVATED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/recovery-activated";
    /// RISC 1.0 2.10
    pub const RECOVERY_INFORMATION_CHANGED: &str =
        "https://schemas.openid.net/secevent/risc/event-type/recovery-information-changed";
    /// RISC 1.0 2.11 (deprecated: use CAEP session-revoked)
    pub const SESSIONS_REVOKED: &str = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked";

    /// All event type URIs known to this crate.
    pub const ALL: [&str; 24] = [
        VERIFICATION,
        STREAM_UPDATED,
        SESSION_REVOKED,
        TOKEN_CLAIMS_CHANGE,
        CREDENTIAL_CHANGE,
        ASSURANCE_LEVEL_CHANGE,
        DEVICE_COMPLIANCE_CHANGE,
        SESSION_ESTABLISHED,
        SESSION_PRESENTED,
        RISK_LEVEL_CHANGE,
        ACCOUNT_CREDENTIAL_CHANGE_REQUIRED,
        ACCOUNT_PURGED,
        ACCOUNT_DISABLED,
        ACCOUNT_ENABLED,
        IDENTIFIER_CHANGED,
        IDENTIFIER_RECYCLED,
        CREDENTIAL_COMPROMISE,
        OPT_IN,
        OPT_OUT_INITIATED,
        OPT_OUT_CANCELLED,
        OPT_OUT_EFFECTIVE,
        RECOVERY_ACTIVATED,
        RECOVERY_INFORMATION_CHANGED,
        SESSIONS_REVOKED,
    ];
}

string_enum!(
    /// CAEP 1.0 Section 2 `initiating_entity`.
    InitiatingEntity { Admin => "admin", User => "user", Policy => "policy", System => "system" }
);
string_enum!(
    /// CAEP 1.0 3.3.1 `credential_type` (also used by RISC credential-compromise).
    CredentialType {
        Password => "password", Pin => "pin", X509 => "x509",
        Fido2Platform => "fido2-platform", Fido2Roaming => "fido2-roaming",
        FidoU2f => "fido-u2f", VerifiableCredential => "verifiable-credential",
        PhoneVoice => "phone-voice", PhoneSms => "phone-sms", App => "app",
    }
);
string_enum!(
    /// CAEP 1.0 3.3.1 `change_type`.
    ChangeType { Create => "create", Revoke => "revoke", Update => "update", Delete => "delete" }
);
string_enum!(
    /// CAEP 1.0 3.4.1 `namespace`. Custom namespaces are allowed (`Other`).
    AssuranceNamespace {
        Rfc8176 => "RFC8176", Rfc6711 => "RFC6711", IsoIec29115 => "ISO-IEC-29115",
        NistIal => "NIST-IAL", NistAal => "NIST-AAL", NistFal => "NIST-FAL",
    }
);
string_enum!(
    /// CAEP 1.0 3.4.1 `change_direction`.
    ChangeDirection { Increase => "increase", Decrease => "decrease" }
);
string_enum!(
    /// CAEP 1.0 3.5.1 compliance status.
    ComplianceStatus { Compliant => "compliant", NotCompliant => "not-compliant" }
);
string_enum!(
    /// CAEP 1.0 3.8.1 risk level.
    RiskLevel { Low => "LOW", Medium => "MEDIUM", High => "HIGH" }
);
string_enum!(
    /// CAEP 1.0 3.8.1 `principal`. Other entities defined per SSF Section 2 are allowed.
    RiskPrincipal {
        User => "USER", Device => "DEVICE", Session => "SESSION", Tenant => "TENANT",
        OrgUnit => "ORG_UNIT", Group => "GROUP",
    }
);
string_enum!(
    /// RISC 1.0 2.3 account-disabled `reason`.
    AccountDisabledReason { Hijacking => "hijacking", BulkAccount => "bulk-account" }
);
string_enum!(
    /// SSF 1.0 8.1.2.1 stream status values.
    StreamState { Enabled => "enabled", Paused => "paused", Disabled => "disabled" }
);

/// A `reason_admin` / `reason_user` value. CAEP 1.0 Section 2 defines it as an object
/// mapping BCP 47 language tags to messages. RISC 1.0 2.7 does not define a format,
/// so a plain string is accepted as well.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ReasonText {
    /// Language tag -> message.
    Localized(BTreeMap<String, String>),
    /// Unlocalized string.
    Plain(String),
}

impl ReasonText {
    /// A single-language reason.
    pub fn en(msg: impl Into<String>) -> Self {
        ReasonText::Localized(BTreeMap::from([("en".to_string(), msg.into())]))
    }
}

/// Optional claims shared by all CAEP events (CAEP 1.0 Section 2), plus the
/// legacy in-event `subject` member allowed by SSF 1.0 Section 3.1.1.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CaepCommon {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_timestamp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiating_entity: Option<InitiatingEntity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_admin: Option<ReasonText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_user: Option<ReasonText>,
    /// Legacy subject inside the event object (SSF 1.0 3.1.1). `sub_id` is still required.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<SubjectId>,
}

macro_rules! payload {
    ($(#[$m:meta])* $name:ident { $($(#[$fm:meta])* $field:ident : $ty:ty),* $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
        pub struct $name {
            $($(#[$fm])* pub $field: $ty,)*
            /// Members not defined by the specification (preserved).
            #[serde(flatten)]
            pub extra: Map<String, Value>,
        }
    };
}

payload!(
    /// SSF 1.0 8.1.4.1 verification event.
    Verification {
        #[serde(skip_serializing_if = "Option::is_none")]
        state: Option<String>,
    }
);
payload!(
    /// SSF 1.0 8.1.5 stream-updated event.
    StreamUpdated {
        status: StreamStateField,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    }
);

/// Wrapper so that [`StreamState`] can have a `Default` for the payload macro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StreamStateField(pub StreamState);
impl Default for StreamStateField {
    fn default() -> Self {
        StreamStateField(StreamState::Enabled)
    }
}

payload!(
    /// CAEP 1.0 3.1 session-revoked (no event-specific claims).
    SessionRevoked {
        #[serde(flatten)]
        common: CaepCommon,
    }
);
payload!(
    /// CAEP 1.0 3.2 token-claims-change.
    TokenClaimsChange {
        /// REQUIRED: one or more claims with their new values.
        #[serde(default)]
        claims: Map<String, Value>,
        #[serde(flatten)]
        common: CaepCommon,
    }
);
payload!(
    /// CAEP 1.0 3.3 credential-change.
    CredentialChange {
        #[serde(skip_serializing_if = "Option::is_none")]
        credential_type: Option<CredentialType>,
        #[serde(skip_serializing_if = "Option::is_none")]
        change_type: Option<ChangeType>,
        #[serde(skip_serializing_if = "Option::is_none")]
        friendly_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        x509_issuer: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        x509_serial: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        fido2_aaguid: Option<String>,
        #[serde(flatten)]
        common: CaepCommon,
    }
);
payload!(
    /// CAEP 1.0 3.4 assurance-level-change.
    AssuranceLevelChange {
        #[serde(skip_serializing_if = "Option::is_none")]
        namespace: Option<AssuranceNamespace>,
        #[serde(skip_serializing_if = "Option::is_none")]
        current_level: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        previous_level: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        change_direction: Option<ChangeDirection>,
        #[serde(flatten)]
        common: CaepCommon,
    }
);
payload!(
    /// CAEP 1.0 3.5 device-compliance-change.
    DeviceComplianceChange {
        #[serde(skip_serializing_if = "Option::is_none")]
        previous_status: Option<ComplianceStatus>,
        #[serde(skip_serializing_if = "Option::is_none")]
        current_status: Option<ComplianceStatus>,
        #[serde(flatten)]
        common: CaepCommon,
    }
);
payload!(
    /// CAEP 1.0 3.6 session-established.
    SessionEstablished {
        #[serde(skip_serializing_if = "Option::is_none")]
        fp_ua: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        acr: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        amr: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ext_id: Option<String>,
        #[serde(flatten)]
        common: CaepCommon,
    }
);
payload!(
    /// CAEP 1.0 3.7 session-presented.
    SessionPresented {
        #[serde(skip_serializing_if = "Option::is_none")]
        fp_ua: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ext_id: Option<String>,
        #[serde(flatten)]
        common: CaepCommon,
    }
);
payload!(
    /// CAEP 1.0 3.8 risk-level-change.
    RiskLevelChange {
        #[serde(skip_serializing_if = "Option::is_none")]
        risk_reason: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        principal: Option<RiskPrincipal>,
        #[serde(skip_serializing_if = "Option::is_none")]
        current_level: Option<RiskLevel>,
        #[serde(skip_serializing_if = "Option::is_none")]
        previous_level: Option<RiskLevel>,
        #[serde(flatten)]
        common: CaepCommon,
    }
);
payload!(
    /// RISC 1.0 events without attributes (2.1, 2.2, 2.4, 2.6, 2.8.x, 2.9, 2.10, 2.11).
    RiscEmpty {}
);
payload!(
    /// RISC 1.0 2.3 account-disabled.
    AccountDisabled {
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<AccountDisabledReason>,
    }
);
payload!(
    /// RISC 1.0 2.5 identifier-changed.
    IdentifierChanged {
        #[serde(rename = "new-value", skip_serializing_if = "Option::is_none")]
        new_value: Option<String>,
    }
);
payload!(
    /// RISC 1.0 2.7 credential-compromise.
    CredentialCompromise {
        #[serde(skip_serializing_if = "Option::is_none")]
        credential_type: Option<CredentialType>,
        #[serde(skip_serializing_if = "Option::is_none")]
        event_timestamp: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason_admin: Option<ReasonText>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason_user: Option<ReasonText>,
    }
);

/// A typed security event: one entry of the SET `events` claim.
#[derive(Debug, Clone, PartialEq)]
pub enum SecEvent {
    Verification(Verification),
    StreamUpdated(StreamUpdated),
    SessionRevoked(SessionRevoked),
    TokenClaimsChange(TokenClaimsChange),
    CredentialChange(CredentialChange),
    AssuranceLevelChange(AssuranceLevelChange),
    DeviceComplianceChange(DeviceComplianceChange),
    SessionEstablished(SessionEstablished),
    SessionPresented(SessionPresented),
    RiskLevelChange(RiskLevelChange),
    AccountCredentialChangeRequired(RiscEmpty),
    AccountPurged(RiscEmpty),
    AccountDisabled(AccountDisabled),
    AccountEnabled(RiscEmpty),
    IdentifierChanged(IdentifierChanged),
    IdentifierRecycled(RiscEmpty),
    CredentialCompromise(CredentialCompromise),
    OptIn(RiscEmpty),
    OptOutInitiated(RiscEmpty),
    OptOutCancelled(RiscEmpty),
    OptOutEffective(RiscEmpty),
    RecoveryActivated(RiscEmpty),
    RecoveryInformationChanged(RiscEmpty),
    /// Deprecated by RISC 1.0 2.11; new implementations must use CAEP session-revoked.
    SessionsRevoked(RiscEmpty),
    /// Any event type this crate does not model.
    Unknown {
        event_type: String,
        payload: Value,
    },
}

macro_rules! event_dispatch {
    ($($variant:ident => $uri:path),+ $(,)?) => {
        impl SecEvent {
            /// Event type URI.
            pub fn event_type(&self) -> &str {
                match self { $(SecEvent::$variant(_) => $uri,)+ SecEvent::Unknown { event_type, .. } => event_type }
            }
            /// Parse a payload for a given event type URI.
            pub fn from_parts(event_type: &str, payload: Value) -> Result<Self, serde_json::Error> {
                Ok(match event_type {
                    $($uri => SecEvent::$variant(serde_json::from_value(payload)?),)+
                    _ => SecEvent::Unknown { event_type: event_type.to_string(), payload },
                })
            }
            /// Serialize the payload (the value under the event type URI).
            pub fn payload(&self) -> Value {
                match self {
                    $(SecEvent::$variant(p) => serde_json::to_value(p).expect("payload serializes"),)+
                    SecEvent::Unknown { payload, .. } => payload.clone(),
                }
            }
        }
    };
}

event_dispatch!(
    Verification => uri::VERIFICATION,
    StreamUpdated => uri::STREAM_UPDATED,
    SessionRevoked => uri::SESSION_REVOKED,
    TokenClaimsChange => uri::TOKEN_CLAIMS_CHANGE,
    CredentialChange => uri::CREDENTIAL_CHANGE,
    AssuranceLevelChange => uri::ASSURANCE_LEVEL_CHANGE,
    DeviceComplianceChange => uri::DEVICE_COMPLIANCE_CHANGE,
    SessionEstablished => uri::SESSION_ESTABLISHED,
    SessionPresented => uri::SESSION_PRESENTED,
    RiskLevelChange => uri::RISK_LEVEL_CHANGE,
    AccountCredentialChangeRequired => uri::ACCOUNT_CREDENTIAL_CHANGE_REQUIRED,
    AccountPurged => uri::ACCOUNT_PURGED,
    AccountDisabled => uri::ACCOUNT_DISABLED,
    AccountEnabled => uri::ACCOUNT_ENABLED,
    IdentifierChanged => uri::IDENTIFIER_CHANGED,
    IdentifierRecycled => uri::IDENTIFIER_RECYCLED,
    CredentialCompromise => uri::CREDENTIAL_COMPROMISE,
    OptIn => uri::OPT_IN,
    OptOutInitiated => uri::OPT_OUT_INITIATED,
    OptOutCancelled => uri::OPT_OUT_CANCELLED,
    OptOutEffective => uri::OPT_OUT_EFFECTIVE,
    RecoveryActivated => uri::RECOVERY_ACTIVATED,
    RecoveryInformationChanged => uri::RECOVERY_INFORMATION_CHANGED,
    SessionsRevoked => uri::SESSIONS_REVOKED,
);

impl SecEvent {
    /// A CAEP session-revoked event with an optional event timestamp.
    pub fn session_revoked(event_timestamp: Option<i64>) -> Self {
        SecEvent::SessionRevoked(SessionRevoked {
            common: CaepCommon {
                event_timestamp,
                ..Default::default()
            },
            ..Default::default()
        })
    }

    /// Check REQUIRED members and enumerated values defined by the specs.
    /// Returns human-readable problems (empty if conformant).
    pub fn validate(&self) -> Vec<String> {
        let mut p = Vec::new();
        let mut need = |ok: bool, what: &str| {
            if !ok {
                p.push(format!("{}: {what}", self.event_type()));
            }
        };
        let common = |c: &CaepCommon, need: &mut dyn FnMut(bool, &str)| {
            if let Some(ie) = &c.initiating_entity {
                need(
                    ie.is_known(),
                    "initiating_entity must be admin, user, policy or system",
                );
            }
        };
        match self {
            SecEvent::TokenClaimsChange(e) => {
                need(!e.claims.is_empty(), "`claims` is REQUIRED and must not be empty");
                common(&e.common, &mut need);
            }
            SecEvent::CredentialChange(e) => {
                need(e.credential_type.is_some(), "`credential_type` is REQUIRED");
                match &e.change_type {
                    None => need(false, "`change_type` is REQUIRED"),
                    Some(c) => need(c.is_known(), "`change_type` must be create/revoke/update/delete"),
                }
                common(&e.common, &mut need);
            }
            SecEvent::AssuranceLevelChange(e) => {
                need(e.namespace.is_some(), "`namespace` is REQUIRED");
                need(e.current_level.is_some(), "`current_level` is REQUIRED");
                if let Some(d) = &e.change_direction {
                    need(d.is_known(), "`change_direction` must be increase or decrease");
                }
                common(&e.common, &mut need);
            }
            SecEvent::DeviceComplianceChange(e) => {
                for (name, v) in [
                    ("previous_status", &e.previous_status),
                    ("current_status", &e.current_status),
                ] {
                    match v {
                        None => need(false, &format!("`{name}` is REQUIRED")),
                        Some(s) => need(
                            s.is_known(),
                            &format!("`{name}` must be compliant or not-compliant"),
                        ),
                    }
                }
                common(&e.common, &mut need);
            }
            SecEvent::RiskLevelChange(e) => {
                need(e.principal.is_some(), "`principal` is REQUIRED");
                match &e.current_level {
                    None => need(false, "`current_level` is REQUIRED"),
                    Some(l) => need(l.is_known(), "`current_level` must be LOW, MEDIUM or HIGH"),
                }
                if let Some(l) = &e.previous_level {
                    need(l.is_known(), "`previous_level` must be LOW, MEDIUM or HIGH");
                }
                common(&e.common, &mut need);
            }
            SecEvent::SessionRevoked(e) => common(&e.common, &mut need),
            SecEvent::SessionEstablished(e) => common(&e.common, &mut need),
            SecEvent::SessionPresented(e) => common(&e.common, &mut need),
            SecEvent::CredentialCompromise(e) => {
                need(e.credential_type.is_some(), "`credential_type` is REQUIRED");
            }
            SecEvent::StreamUpdated(e) => need(
                e.status.0.is_known(),
                "`status` must be enabled, paused or disabled",
            ),
            _ => {}
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unknown_values_survive() {
        let v = json!({"credential_type": "smartcard", "change_type": "create", "x-vendor": 1});
        let e = SecEvent::from_parts(uri::CREDENTIAL_CHANGE, v.clone()).unwrap();
        assert_eq!(e.payload(), v);
        assert!(e.validate().is_empty(), "custom credential types are allowed");
        let bad = SecEvent::from_parts(
            uri::CREDENTIAL_CHANGE,
            json!({"credential_type": "pin", "change_type": "zap"}),
        )
        .unwrap();
        assert_eq!(bad.validate().len(), 1);
    }

    #[test]
    fn unknown_event_type_is_kept() {
        let e = SecEvent::from_parts("urn:example:x", json!({"a": 1})).unwrap();
        assert_eq!(e.event_type(), "urn:example:x");
        assert_eq!(e.payload(), json!({"a": 1}));
    }

    #[test]
    fn required_claims_are_reported() {
        let e = SecEvent::from_parts(uri::RISK_LEVEL_CHANGE, json!({"current_level": "EXTREME"})).unwrap();
        assert_eq!(e.validate().len(), 2);
    }
}
