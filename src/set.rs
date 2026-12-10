//! Security Event Tokens (RFC 8417) profiled by SSF 1.0 Section 4:
//! claims model, builder, signer and verifier.

use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::jwk::{Jwk, JwkSet, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::delivery::SetErrorCode;
use crate::event::SecEvent;
use crate::subject::SubjectId;

/// JOSE `typ` header value required by SSF 1.0 Section 4.1.1 (RFC 8417 Section 2.3).
pub const SET_TYP: &str = "secevent+jwt";
/// Media type for SETs in push delivery (RFC 8935 Section 2.1).
pub const SET_MEDIA_TYPE: &str = "application/secevent+jwt";

/// Current UNIX time in seconds.
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The JWT `aud` claim: a single string or an array of strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    /// All audience values.
    pub fn values(&self) -> Vec<&str> {
        match self {
            Audience::One(s) => vec![s.as_str()],
            Audience::Many(v) => v.iter().map(String::as_str).collect(),
        }
    }

    /// Whether `value` is one of the audience values.
    pub fn contains(&self, value: &str) -> bool {
        self.values().contains(&value)
    }
}

impl From<&str> for Audience {
    fn from(s: &str) -> Self {
        Audience::One(s.to_string())
    }
}
impl From<String> for Audience {
    fn from(s: String) -> Self {
        Audience::One(s)
    }
}

/// SET claims. Parsing is lenient (RFC 9493 examples omit `jti`); [`SetVerifier`]
/// enforces the RFC 8417 / SSF requirements.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SetClaims {
    pub iss: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iat: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    /// SSF 1.0 4.1.9 transaction identifier (SHOULD be set by transmitters).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txn: Option<String>,
    /// RFC 8417 time of event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub toe: Option<i64>,
    /// SSF 1.0 3.1 primary subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_id: Option<SubjectId>,
    /// Event type URI -> event payload.
    pub events: Map<String, Value>,
    /// Any other claims (preserved).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl SetClaims {
    /// Typed view of all events.
    pub fn typed_events(&self) -> Result<Vec<SecEvent>, serde_json::Error> {
        self.events
            .iter()
            .map(|(k, v)| SecEvent::from_parts(k, v.clone()))
            .collect()
    }

    /// The (first) event. SSF 1.0 4.2.1: the `events` claim SHOULD contain only one event.
    pub fn event(&self) -> Result<SecEvent, SetError> {
        let (k, v) = self
            .events
            .iter()
            .next()
            .ok_or(SetError::MissingClaim("events"))?;
        SecEvent::from_parts(k, v.clone()).map_err(|e| SetError::Malformed(e.to_string()))
    }
}

/// Builds [`SetClaims`] with a fresh `jti` and the current `iat`.
#[derive(Debug, Clone)]
pub struct SetBuilder {
    claims: SetClaims,
}

impl SetBuilder {
    /// Start a SET for the given issuer.
    pub fn new(iss: impl Into<String>) -> Self {
        SetBuilder {
            claims: SetClaims {
                iss: iss.into(),
                jti: Some(uuid::Uuid::new_v4().simple().to_string()),
                iat: Some(now()),
                aud: None,
                txn: None,
                toe: None,
                sub_id: None,
                events: Map::new(),
                extra: Map::new(),
            },
        }
    }
    pub fn audience(mut self, aud: impl Into<Audience>) -> Self {
        self.claims.aud = Some(aud.into());
        self
    }
    pub fn subject(mut self, sub_id: SubjectId) -> Self {
        self.claims.sub_id = Some(sub_id);
        self
    }
    pub fn event(mut self, event: &SecEvent) -> Self {
        self.claims
            .events
            .insert(event.event_type().to_string(), event.payload());
        self
    }
    pub fn txn(mut self, txn: impl Into<String>) -> Self {
        self.claims.txn = Some(txn.into());
        self
    }
    pub fn jti(mut self, jti: impl Into<String>) -> Self {
        self.claims.jti = Some(jti.into());
        self
    }
    pub fn iat(mut self, iat: i64) -> Self {
        self.claims.iat = Some(iat);
        self
    }
    pub fn claim(mut self, name: impl Into<String>, value: Value) -> Self {
        self.claims.extra.insert(name.into(), value);
        self
    }
    pub fn build(self) -> SetClaims {
        self.claims
    }
}

/// Errors from building, signing or verifying SETs. Each maps to an RFC 8935
/// error code via [`SetError::error_code`].
#[derive(Debug, thiserror::Error)]
pub enum SetError {
    #[error("malformed SET: {0}")]
    Malformed(String),
    #[error("JOSE header `typ` must be `secevent+jwt`, got {0:?}")]
    WrongType(Option<String>),
    #[error("algorithm {0:?} is not accepted")]
    AlgorithmNotAllowed(Algorithm),
    #[error("no verification key matches kid {0:?}")]
    UnknownKey(Option<String>),
    #[error("signature verification failed")]
    BadSignature,
    #[error("issuer {0:?} does not match the expected issuer")]
    InvalidIssuer(String),
    #[error("audience does not include this receiver")]
    InvalidAudience,
    #[error("required claim `{0}` is missing or empty")]
    MissingClaim(&'static str),
    #[error("claim `{0}` must not be present in an SSF SET")]
    ForbiddenClaim(&'static str),
    #[error("`iat` is in the future")]
    IssuedInFuture,
    #[error("SET is older than the accepted maximum age")]
    TooOld,
    #[error("key error: {0}")]
    Key(String),
}

impl SetError {
    /// RFC 8935 Section 2.4 error code for this failure.
    pub fn error_code(&self) -> SetErrorCode {
        match self {
            SetError::UnknownKey(_) | SetError::BadSignature | SetError::Key(_) => SetErrorCode::InvalidKey,
            SetError::InvalidIssuer(_) => SetErrorCode::InvalidIssuer,
            SetError::InvalidAudience => SetErrorCode::InvalidAudience,
            _ => SetErrorCode::InvalidRequest,
        }
    }
}

fn family_ok(alg: Algorithm, pem_kind: &str) -> bool {
    use Algorithm::*;
    match pem_kind {
        "rsa" => matches!(alg, RS256 | RS384 | RS512 | PS256 | PS384 | PS512),
        "ec" => matches!(alg, ES256 | ES384),
        _ => false,
    }
}

/// Signs SETs with an explicit `typ: secevent+jwt` header.
#[derive(Clone)]
pub struct SetSigner {
    key: EncodingKey,
    alg: Algorithm,
    kid: Option<String>,
}

impl std::fmt::Debug for SetSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetSigner")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

impl SetSigner {
    /// Create a signer from a PEM private key (PKCS#8 or PKCS#1 RSA, PKCS#8/SEC1 EC).
    /// `alg` selects RSA (RS*/PS*) or EC (ES256/ES384).
    pub fn from_pem(alg: Algorithm, pem: &[u8], kid: Option<String>) -> Result<Self, SetError> {
        let key = if family_ok(alg, "rsa") {
            EncodingKey::from_rsa_pem(pem)
        } else if family_ok(alg, "ec") {
            EncodingKey::from_ec_pem(pem)
        } else {
            return Err(SetError::AlgorithmNotAllowed(alg));
        }
        .map_err(|e| SetError::Key(jwt_error_text(&e)))?;
        Ok(SetSigner { key, alg, kid })
    }

    /// Shared-secret HS256 signer (SSF 1.0 Figure 6 shows HS256; use only when both
    /// parties share a secret).
    pub fn hs256(secret: &[u8], kid: Option<String>) -> Result<Self, SetError> {
        Ok(SetSigner {
            key: EncodingKey::from_secret(secret).map_err(|e| SetError::Key(jwt_error_text(&e)))?,
            alg: Algorithm::HS256,
            kid,
        })
    }

    /// The signing algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The key id placed in the JOSE header.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Sign the claims into a compact JWS.
    pub fn sign(&self, claims: &SetClaims) -> Result<String, SetError> {
        let mut header = Header::new(self.alg);
        header.typ = Some(SET_TYP.to_string());
        header.kid = self.kid.clone();
        jsonwebtoken::encode(&header, claims, &self.key).map_err(|e| SetError::Key(jwt_error_text(&e)))
    }

    /// Public JWK for this signer (not available for HMAC keys).
    pub fn public_jwk(&self) -> Result<Jwk, SetError> {
        if self.alg == Algorithm::HS256 {
            return Err(SetError::Key("HMAC keys have no public JWK".into()));
        }
        let mut jwk =
            Jwk::from_encoding_key(&self.key, self.alg).map_err(|e| SetError::Key(jwt_error_text(&e)))?;
        jwk.common.key_id = self.kid.clone();
        jwk.common.public_key_use = Some(PublicKeyUse::Signature);
        Ok(jwk)
    }

    /// JWK Set containing the public key, for publishing at `jwks_uri`.
    pub fn jwks(&self) -> Result<JwkSet, SetError> {
        Ok(JwkSet {
            keys: vec![self.public_jwk()?],
        })
    }
}

#[derive(Clone)]
struct VerifyKey {
    kid: Option<String>,
    alg: Option<Algorithm>,
    key: DecodingKey,
}

/// Verifies SETs per RFC 8417 and SSF 1.0 Section 4.
///
/// Checks: `typ` header, allowed algorithm, signature, `iss` equality, `aud`
/// membership, `iat` present and not in the future (with leeway), optional maximum
/// age, `jti` present, `events` present with object payloads, `sub_id` present
/// (configurable), `txn` (optional requirement), and absence of `sub` and `exp`.
#[derive(Clone)]
pub struct SetVerifier {
    keys: Vec<VerifyKey>,
    /// Expected issuer (the issuer the transmitter configuration was fetched from).
    pub issuer: String,
    /// Accepted audience values; `None` disables the audience check.
    pub audience: Option<Vec<String>>,
    /// Accepted algorithms (default RS256 and ES256).
    pub algorithms: Vec<Algorithm>,
    /// Clock skew tolerance in seconds (default 60; negative values count as 0).
    pub leeway: i64,
    /// Reject SETs whose `iat` is older than this many seconds (default: no limit;
    /// negative values count as 0).
    pub max_age: Option<i64>,
    /// Require the top-level `sub_id` claim (SSF 1.0 3.1; default true).
    pub require_sub_id: bool,
    /// Require the `txn` claim (SSF 1.0 4.1.9 says SHOULD; default false).
    pub require_txn: bool,
}

impl std::fmt::Debug for SetVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetVerifier")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

/// A SET that passed verification.
#[derive(Debug, Clone)]
pub struct VerifiedSet {
    pub header: Header,
    pub claims: SetClaims,
    /// The compact serialization that was verified.
    pub token: String,
}

impl VerifiedSet {
    /// The `jti` (always present after verification).
    pub fn jti(&self) -> &str {
        self.claims.jti.as_deref().unwrap_or_default()
    }
}

impl SetVerifier {
    /// A verifier for SETs from `issuer`. Add keys and audience before use.
    pub fn new(issuer: impl Into<String>) -> Self {
        SetVerifier {
            keys: Vec::new(),
            issuer: issuer.into(),
            audience: None,
            algorithms: vec![Algorithm::RS256, Algorithm::ES256],
            leeway: 60,
            max_age: None,
            require_sub_id: true,
            require_txn: false,
        }
    }

    /// Set the accepted audience values.
    pub fn with_audience<I: IntoIterator<Item = S>, S: Into<String>>(mut self, aud: I) -> Self {
        self.audience = Some(aud.into_iter().map(Into::into).collect());
        self
    }

    /// Add all signing keys from a JWK Set (e.g. fetched from `jwks_uri`).
    pub fn with_jwks(mut self, jwks: &JwkSet) -> Result<Self, SetError> {
        for jwk in &jwks.keys {
            if matches!(jwk.common.public_key_use, Some(PublicKeyUse::Encryption)) {
                continue;
            }
            let key = DecodingKey::from_jwk(jwk).map_err(|e| SetError::Key(jwt_error_text(&e)))?;
            let alg = jwk.common.key_algorithm.and_then(|a| match a {
                KeyAlgorithm::RS256 => Some(Algorithm::RS256),
                KeyAlgorithm::RS384 => Some(Algorithm::RS384),
                KeyAlgorithm::RS512 => Some(Algorithm::RS512),
                KeyAlgorithm::PS256 => Some(Algorithm::PS256),
                KeyAlgorithm::ES256 => Some(Algorithm::ES256),
                KeyAlgorithm::ES384 => Some(Algorithm::ES384),
                _ => None,
            });
            self.keys.push(VerifyKey {
                kid: jwk.common.key_id.clone(),
                alg,
                key,
            });
        }
        Ok(self)
    }

    /// Add a PEM public key for the given algorithm.
    pub fn with_pem(mut self, alg: Algorithm, pem: &[u8], kid: Option<String>) -> Result<Self, SetError> {
        let key = if family_ok(alg, "rsa") {
            DecodingKey::from_rsa_pem(pem)
        } else if family_ok(alg, "ec") {
            DecodingKey::from_ec_pem(pem)
        } else {
            return Err(SetError::AlgorithmNotAllowed(alg));
        }
        .map_err(|e| SetError::Key(jwt_error_text(&e)))?;
        self.keys.push(VerifyKey {
            kid,
            alg: Some(alg),
            key,
        });
        Ok(self)
    }

    /// Add a shared HS256 secret and allow HS256.
    pub fn with_hs256(mut self, secret: &[u8]) -> Result<Self, SetError> {
        self.keys.push(VerifyKey {
            kid: None,
            alg: Some(Algorithm::HS256),
            key: DecodingKey::from_secret(secret).map_err(|e| SetError::Key(jwt_error_text(&e)))?,
        });
        if !self.algorithms.contains(&Algorithm::HS256) {
            self.algorithms.push(Algorithm::HS256);
        }
        Ok(self)
    }

    /// Verify a compact SET.
    pub fn verify(&self, token: &str) -> Result<VerifiedSet, SetError> {
        let token = token.trim();
        let header =
            jsonwebtoken::decode_header(token).map_err(|e| SetError::Malformed(jwt_error_text(&e)))?;
        check_typ(&header)?;
        if !self.algorithms.contains(&header.alg) {
            return Err(SetError::AlgorithmNotAllowed(header.alg));
        }
        let candidates: Vec<&VerifyKey> = self
            .keys
            .iter()
            .filter(|k| k.alg.is_none_or(|a| a == header.alg))
            .filter(|k| match (&header.kid, &k.kid) {
                (Some(h), Some(k)) => h == k,
                _ => true,
            })
            .collect();
        if candidates.is_empty() {
            return Err(SetError::UnknownKey(header.kid.clone()));
        }
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let mut payload: Option<Value> = None;
        let mut malformed: Option<String> = None;
        for k in candidates {
            match jsonwebtoken::decode::<Value>(token, &k.key, &validation) {
                Ok(data) => {
                    payload = Some(data.claims);
                    break;
                }
                // A broken encoding is reported as such rather than as a bad signature.
                Err(e) if is_encoding_error(&e) => malformed = Some(jwt_error_text(&e)),
                Err(_) => {}
            }
        }
        let payload = match (payload, malformed) {
            (Some(p), _) => p,
            (None, Some(m)) => return Err(SetError::Malformed(m)),
            (None, None) => return Err(SetError::BadSignature),
        };
        let claims = self.check_claims(payload)?;
        Ok(VerifiedSet {
            header,
            claims,
            token: token.to_string(),
        })
    }

    /// Validate decoded claims (also usable for SETs verified elsewhere).
    pub fn check_claims(&self, payload: Value) -> Result<SetClaims, SetError> {
        let obj = payload
            .as_object()
            .ok_or_else(|| SetError::Malformed("payload is not a JSON object".into()))?;
        if obj.contains_key("sub") {
            return Err(SetError::ForbiddenClaim("sub"));
        }
        if obj.contains_key("exp") {
            return Err(SetError::ForbiddenClaim("exp"));
        }
        let claims: SetClaims =
            serde_json::from_value(payload).map_err(|e| SetError::Malformed(e.to_string()))?;
        if claims.iss != self.issuer {
            return Err(SetError::InvalidIssuer(claims.iss));
        }
        if let Some(expected) = &self.audience {
            let aud = claims.aud.as_ref().ok_or(SetError::MissingClaim("aud"))?;
            if !expected.iter().any(|e| aud.contains(e)) {
                return Err(SetError::InvalidAudience);
            }
        }
        let iat = claims.iat.ok_or(SetError::MissingClaim("iat"))?;
        let now = now();
        // Saturating arithmetic: extreme `leeway` / `max_age` settings must not overflow.
        let leeway = self.leeway.max(0);
        if iat > now.saturating_add(leeway) {
            return Err(SetError::IssuedInFuture);
        }
        if let Some(max) = self.max_age
            && iat < now.saturating_sub(max.max(0)).saturating_sub(leeway)
        {
            return Err(SetError::TooOld);
        }
        if claims.jti.as_deref().is_none_or(str::is_empty) {
            return Err(SetError::MissingClaim("jti"));
        }
        if claims.events.is_empty() {
            return Err(SetError::MissingClaim("events"));
        }
        if claims.events.values().any(|v| !v.is_object()) {
            return Err(SetError::Malformed(
                "each event payload must be a JSON object".into(),
            ));
        }
        if self.require_sub_id && claims.sub_id.is_none() {
            return Err(SetError::MissingClaim("sub_id"));
        }
        if self.require_txn && claims.txn.as_deref().is_none_or(str::is_empty) {
            return Err(SetError::MissingClaim("txn"));
        }
        Ok(claims)
    }
}

/// Human-readable text for a `jsonwebtoken` error. Its `Display` prints bare variant
/// names such as `InvalidToken` or `InvalidKeyFormat`.
fn jwt_error_text(e: &jsonwebtoken::errors::Error) -> String {
    use jsonwebtoken::errors::ErrorKind as K;
    match e.kind() {
        K::InvalidToken => {
            "not a compact JWS (expected three base64url parts separated by dots)".into()
        }
        K::InvalidSignature => "signature verification failed".into(),
        K::InvalidEcdsaKey => "not a valid ECDSA key for this algorithm".into(),
        K::InvalidEddsaKey => "not a valid EdDSA key".into(),
        K::InvalidRsaKey(m) => format!("not a valid RSA key: {m}"),
        K::InvalidKeyFormat => "key data is not in a supported format (PEM: PKCS#8, PKCS#1 for RSA, SEC1 for EC; or a JWK whose members do not form a valid key)"
            .into(),
        K::InvalidAlgorithmName => "unknown algorithm name".into(),
        K::UnsupportedAlgorithm => "algorithm not supported for this key".into(),
        K::InvalidAlgorithm | K::MissingAlgorithm => "the key does not match the token's algorithm".into(),
        K::Base64(err) => format!("not valid base64url: {err}"),
        K::Json(err) => format!("not valid JSON: {err}"),
        K::Utf8(err) => format!("not valid UTF-8: {err}"),
        _ => e.to_string(),
    }
}

fn is_encoding_error(e: &jsonwebtoken::errors::Error) -> bool {
    use jsonwebtoken::errors::ErrorKind as K;
    matches!(e.kind(), K::InvalidToken | K::Base64(_) | K::Json(_) | K::Utf8(_))
}

fn check_typ(header: &Header) -> Result<(), SetError> {
    let ok = header.typ.as_deref().is_some_and(|t| {
        let t = t.to_ascii_lowercase();
        t == SET_TYP || t == SET_MEDIA_TYPE
    });
    if ok {
        Ok(())
    } else {
        Err(SetError::WrongType(header.typ.clone()))
    }
}

/// Decode a SET without verifying the signature (for inspection and debugging only).
pub fn decode_unverified(token: &str) -> Result<(Header, Value), SetError> {
    use base64::Engine;
    let token = token.trim();
    let header = jsonwebtoken::decode_header(token).map_err(|e| SetError::Malformed(jwt_error_text(&e)))?;
    let payload_b64 = token
        .split('.')
        .nth(1)
        .ok_or_else(|| SetError::Malformed("not a compact JWS".into()))?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload_b64.trim_end_matches('='))
        .map_err(|e| SetError::Malformed(format!("payload is not valid base64url: {e}")))?;
    let payload = serde_json::from_slice(&bytes)
        .map_err(|e| SetError::Malformed(format!("payload is not valid JSON: {e}")))?;
    Ok((header, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    const EC_PRIV: &[u8] = include_bytes!("../tests/keys/es256-private.pem");
    const EC_PUB: &[u8] = include_bytes!("../tests/keys/es256-public.pem");
    const EC_OTHER: &[u8] = include_bytes!("../tests/keys/other-es256-private.pem");
    const RSA_PRIV: &[u8] = include_bytes!("../tests/keys/rs256-private.pem");
    const RSA_PUB: &[u8] = include_bytes!("../tests/keys/rs256-public.pem");

    fn claims() -> SetClaims {
        SetBuilder::new("https://tr.example.com")
            .audience("https://rp.example.com")
            .subject(SubjectId::email("a@example.com"))
            .event(&SecEvent::session_revoked(Some(1)))
            .txn("t1")
            .build()
    }

    fn verifier() -> SetVerifier {
        SetVerifier::new("https://tr.example.com").with_audience(["https://rp.example.com"])
    }

    #[test]
    fn es256_and_rs256_round_trip() {
        let s = SetSigner::from_pem(Algorithm::ES256, EC_PRIV, Some("k1".into())).unwrap();
        let t = s.sign(&claims()).unwrap();
        let v = verifier()
            .with_pem(Algorithm::ES256, EC_PUB, Some("k1".into()))
            .unwrap();
        let ok = v.verify(&t).unwrap();
        assert_eq!(ok.header.typ.as_deref(), Some(SET_TYP));
        assert!(matches!(ok.claims.event().unwrap(), SecEvent::SessionRevoked(_)));

        let r = SetSigner::from_pem(Algorithm::RS256, RSA_PRIV, None).unwrap();
        let t = r.sign(&claims()).unwrap();
        let v = verifier().with_pem(Algorithm::RS256, RSA_PUB, None).unwrap();
        v.verify(&t).unwrap();
        // JWKS path
        let v = verifier().with_jwks(&r.jwks().unwrap()).unwrap();
        v.verify(&t).unwrap();
    }

    #[test]
    fn rejects_wrong_key_issuer_audience() {
        let s = SetSigner::from_pem(Algorithm::ES256, EC_OTHER, None).unwrap();
        let t = s.sign(&claims()).unwrap();
        let v = verifier().with_pem(Algorithm::ES256, EC_PUB, None).unwrap();
        assert!(matches!(v.verify(&t), Err(SetError::BadSignature)));

        let good = SetSigner::from_pem(Algorithm::ES256, EC_PRIV, None).unwrap();
        let t = good.sign(&claims()).unwrap();
        let mut v2 = v.clone();
        v2.issuer = "https://evil.example.com".into();
        assert_eq!(
            v2.verify(&t).unwrap_err().error_code(),
            SetErrorCode::InvalidIssuer
        );
        let v3 = v.clone().with_audience(["other"]);
        assert_eq!(
            v3.verify(&t).unwrap_err().error_code(),
            SetErrorCode::InvalidAudience
        );
    }

    #[test]
    fn rejects_sub_exp_missing_typ_and_hs256_by_default() {
        let s = SetSigner::hs256(b"secret", None).unwrap();
        let mut c = claims();
        let t = s.sign(&c).unwrap();
        let v = verifier().with_hs256(b"secret").unwrap();
        v.verify(&t).unwrap();
        assert!(matches!(
            verifier().verify(&t),
            Err(SetError::AlgorithmNotAllowed(_))
        ));

        c.extra.insert("sub".into(), "x".into());
        let t = s.sign(&c).unwrap();
        assert!(matches!(v.verify(&t), Err(SetError::ForbiddenClaim("sub"))));
        let mut c = claims();
        c.extra.insert("exp".into(), 9999999999i64.into());
        assert!(matches!(
            v.verify(&s.sign(&c).unwrap()),
            Err(SetError::ForbiddenClaim("exp"))
        ));

        let plain = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims(),
            &EncodingKey::from_secret(b"secret").unwrap(),
        )
        .unwrap();
        assert!(matches!(v.verify(&plain), Err(SetError::WrongType(_))));
    }

    #[test]
    fn rejects_future_old_and_missing_sub_id() {
        let s = SetSigner::hs256(b"k", None).unwrap();
        let v = verifier().with_hs256(b"k").unwrap();
        let c = SetBuilder::new("https://tr.example.com")
            .audience("https://rp.example.com")
            .event(&SecEvent::session_revoked(None))
            .build();
        assert!(matches!(
            v.verify(&s.sign(&c).unwrap()),
            Err(SetError::MissingClaim("sub_id"))
        ));
        let mut c = claims();
        c.iat = Some(now() + 3600);
        assert!(matches!(
            v.verify(&s.sign(&c).unwrap()),
            Err(SetError::IssuedInFuture)
        ));
        c.iat = Some(now() - 3600);
        let mut v2 = v.clone();
        v2.max_age = Some(600);
        assert!(matches!(v2.verify(&s.sign(&c).unwrap()), Err(SetError::TooOld)));
    }

    #[test]
    fn decode_unverified_works() {
        let s = SetSigner::hs256(b"k", None).unwrap();
        let t = s.sign(&claims()).unwrap();
        let (h, p) = decode_unverified(&t).unwrap();
        assert_eq!(h.typ.as_deref(), Some(SET_TYP));
        assert_eq!(p["iss"], "https://tr.example.com");
    }

    #[test]
    fn extreme_leeway_and_max_age_do_not_overflow() {
        // Regression: `now + leeway` and `now - max_age - leeway` overflowed (a panic in
        // debug builds, a wrapped and therefore wrong comparison in release builds).
        let s = SetSigner::hs256(b"k", None).unwrap();
        let fresh = s.sign(&claims()).unwrap();
        let mut old = claims();
        old.iat = Some(i64::MIN);
        let old = s.sign(&old).unwrap();
        let mut future = claims();
        future.iat = Some(i64::MAX);
        let future = s.sign(&future).unwrap();
        for leeway in [i64::MIN, -1, 0, 60, i64::MAX] {
            for max_age in [None, Some(i64::MIN), Some(-5), Some(0), Some(600), Some(i64::MAX)] {
                let mut v = verifier().with_hs256(b"k").unwrap();
                v.leeway = leeway;
                v.max_age = max_age;
                assert!(
                    v.verify(&fresh).is_ok(),
                    "fresh, leeway {leeway} max_age {max_age:?}"
                );
                // Exact answers in i128: `iat = i64::MIN` is too old unless the limit
                // now - max_age - leeway lies below i64::MIN; `iat = i64::MAX` is in the
                // future unless the leeway is unbounded.
                let too_old = max_age.is_some_and(|m| {
                    let limit = i128::from(now()) - i128::from(m.max(0)) - i128::from(leeway.max(0));
                    i128::from(i64::MIN) < limit
                });
                assert_eq!(
                    v.verify(&old).is_err(),
                    too_old,
                    "old, leeway {leeway} max_age {max_age:?}"
                );
                assert_eq!(
                    v.verify(&future).is_err(),
                    leeway < i64::MAX,
                    "future, leeway {leeway} max_age {max_age:?}"
                );
            }
        }
    }

    #[test]
    fn error_messages_are_readable() {
        let v = verifier().with_hs256(b"k").unwrap();
        for bad in ["", "abc", "a.b", "%%%.%%%.%%%"] {
            let msg = v.verify(bad).unwrap_err().to_string();
            assert!(!msg.contains("InvalidToken"), "{bad:?}: {msg}");
            assert!(msg.starts_with("malformed SET: "), "{bad:?}: {msg}");
            assert!(decode_unverified(bad).is_err());
        }
        let e = SetSigner::from_pem(Algorithm::ES256, b"not a key", None).unwrap_err();
        assert!(!e.to_string().contains("InvalidKeyFormat"), "{e}");
        let e = SetSigner::from_pem(Algorithm::ES256, RSA_PRIV, None).unwrap_err();
        assert!(e.to_string().starts_with("key error: "), "{e}");
    }

    #[test]
    fn correctly_signed_garbage_payload_is_malformed_not_bad_signature() {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let header = b64(br#"{"typ":"secevent+jwt","alg":"HS256"}"#);
        let key = EncodingKey::from_secret(b"k").unwrap();
        let v = verifier().with_hs256(b"k").unwrap();
        for payload in [&b"not json"[..], b"\xff\xfe", b"[1,2]", b"\"s\""] {
            let msg = format!("{header}.{}", b64(payload));
            let sig = jsonwebtoken::crypto::sign(msg.as_bytes(), &key, Algorithm::HS256).unwrap();
            let token = format!("{msg}.{sig}");
            let err = v.verify(&token).unwrap_err();
            assert!(matches!(err, SetError::Malformed(_)), "{payload:?}: {err}");
            assert_eq!(err.error_code(), SetErrorCode::InvalidRequest);
        }
        // A wrong key still reports a bad signature.
        let t = SetSigner::hs256(b"other", None).unwrap().sign(&claims()).unwrap();
        assert!(matches!(v.verify(&t), Err(SetError::BadSignature)));
    }
}
