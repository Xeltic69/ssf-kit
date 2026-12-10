//! Transmitter Configuration Metadata (SSF 1.0 Section 7).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use url::Url;

/// Delivery method URI for push delivery (SSF 1.0 6.1.1, RFC 8935).
pub const DELIVERY_PUSH: &str = "urn:ietf:rfc:8935";
/// Delivery method URI for poll delivery (SSF 1.0 6.1.2, RFC 8936).
pub const DELIVERY_POLL: &str = "urn:ietf:rfc:8936";
/// Well-known path suffix (SSF 1.0 7.2).
pub const WELL_KNOWN_SSF: &str = "/.well-known/ssf-configuration";
/// Legacy RISC well-known path suffix (SSF 1.0 7.2.2).
pub const WELL_KNOWN_RISC: &str = "/.well-known/risc-configuration";

string_enum!(
    /// SSF 1.0 7.1 `default_subjects`.
    DefaultSubjects { All => "ALL", None => "NONE" }
);

/// SSF 1.0 7.1.1 authorization scheme.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationScheme {
    /// REQUIRED URN of the protocol, e.g. `urn:ietf:rfc:6749`.
    pub spec_urn: String,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// SSF 1.0 7.1 Transmitter Configuration Metadata.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TransmitterConfiguration {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_version: Option<String>,
    pub issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivery_methods_supported: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub configuration_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub add_subject_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remove_subject_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub critical_subject_members: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_schemes: Option<Vec<AuthorizationScheme>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_subjects: Option<DefaultSubjects>,
    /// Other metadata (SSF 7.2.3: other claims MAY be returned).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One finding from [`TransmitterConfiguration::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// `true` for a MUST violation, `false` for a SHOULD/RECOMMENDED gap.
    pub error: bool,
    pub message: String,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let level = if self.error { "error" } else { "warning" };
        write!(f, "{level}: {}", self.message)
    }
}

/// Options for configuration validation.
#[derive(Debug, Clone, Default)]
pub struct ValidationOptions {
    /// Allow `http://` URLs for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`).
    /// Only for local development and tests.
    pub allow_insecure_localhost: bool,
}

fn is_loopback(u: &Url) -> bool {
    matches!(
        u.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("[::1]")
    )
}

impl TransmitterConfiguration {
    /// Validate against SSF 1.0 Section 7. `expected_issuer` is the issuer URL used
    /// to retrieve the document (7.2.4: `issuer` MUST be identical to it).
    pub fn validate(&self, expected_issuer: Option<&str>, opts: &ValidationOptions) -> Vec<Finding> {
        let mut f = Vec::new();
        let mut err = |m: String| {
            f.push(Finding {
                error: true,
                message: m,
            })
        };
        let https_ok = |u: &Url| u.scheme() == "https" || (opts.allow_insecure_localhost && is_loopback(u));
        match Url::parse(&self.issuer) {
            Err(e) => err(format!("issuer is not a URL: {e}")),
            Ok(u) => {
                if !https_ok(&u) {
                    err("issuer must use the https scheme".into());
                }
                if u.query().is_some() || u.fragment().is_some() {
                    err("issuer must not have a query or fragment component".into());
                }
            }
        }
        if let Some(exp) = expected_issuer
            && exp != self.issuer
        {
            err(format!(
                "issuer {:?} is not identical to the requested issuer {exp:?}",
                self.issuer
            ));
        }
        let endpoints = [
            ("jwks_uri", &self.jwks_uri),
            ("configuration_endpoint", &self.configuration_endpoint),
            ("status_endpoint", &self.status_endpoint),
            ("add_subject_endpoint", &self.add_subject_endpoint),
            ("remove_subject_endpoint", &self.remove_subject_endpoint),
            ("verification_endpoint", &self.verification_endpoint),
        ];
        for (name, v) in endpoints {
            if let Some(v) = v {
                match Url::parse(v) {
                    Err(e) => err(format!("{name} is not a URL: {e}")),
                    Ok(u) if !https_ok(&u) => err(format!("{name} must use HTTP over TLS (https)")),
                    _ => {}
                }
            }
        }
        if let Some(ds) = &self.default_subjects
            && !ds.is_known()
        {
            err(format!("default_subjects must be ALL or NONE, got {ds:?}"));
        }
        for (name, empty) in [
            (
                "delivery_methods_supported",
                self.delivery_methods_supported
                    .as_ref()
                    .is_some_and(Vec::is_empty),
            ),
            (
                "critical_subject_members",
                self.critical_subject_members.as_ref().is_some_and(Vec::is_empty),
            ),
            (
                "authorization_schemes",
                self.authorization_schemes.as_ref().is_some_and(Vec::is_empty),
            ),
        ] {
            if empty {
                err(format!(
                    "{name}: claims with zero elements must be omitted (7.2.3)"
                ));
            }
        }
        if let Some(s) = &self.authorization_schemes
            && s.iter().any(|a| a.spec_urn.is_empty())
        {
            err("authorization_schemes: spec_urn is REQUIRED".into());
        }
        if self.delivery_methods_supported.is_none() {
            f.push(Finding {
                error: false,
                message: "delivery_methods_supported is RECOMMENDED".into(),
            });
        }
        if self.jwks_uri.is_none() {
            f.push(Finding {
                error: false,
                message: "jwks_uri is absent: it MUST be present if the transmitter signs SETs".into(),
            });
        }
        if self.spec_version.is_none() {
            f.push(Finding {
                error: false,
                message: "spec_version absent: transmitter is assumed to implement 1_0-ID1, not 1_0 final"
                    .into(),
            });
        }
        if let Some(v) = self.spec_version.as_deref().filter(|v| *v != "1_0") {
            f.push(Finding {
                error: false,
                message: format!(
                    "spec_version {v:?}: transmitter implements a draft, not the 1_0 final spec"
                ),
            });
        }
        for m in self.delivery_methods_supported.iter().flatten() {
            if m != DELIVERY_PUSH && m != DELIVERY_POLL {
                f.push(Finding {
                    error: false,
                    message: format!("delivery method {m:?} is not defined by SSF 1.0 (6.1)"),
                });
            }
        }
        f
    }
}

/// Build the well-known configuration URL for an issuer (SSF 1.0 7.2): the
/// well-known path is inserted between host and path, after removing a trailing `/`.
pub fn well_known_url(issuer: &str, suffix: &str) -> Result<Url, url::ParseError> {
    let mut u = Url::parse(issuer)?;
    let path = u.path().trim_end_matches('/').to_string();
    u.set_path(&format!("{suffix}{path}"));
    u.set_query(None);
    u.set_fragment(None);
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn well_known_paths_match_spec_figures() {
        assert_eq!(
            well_known_url("https://tr.example.com", WELL_KNOWN_SSF)
                .unwrap()
                .as_str(),
            "https://tr.example.com/.well-known/ssf-configuration"
        );
        assert_eq!(
            well_known_url("https://tr.example.com/issuer1/", WELL_KNOWN_SSF)
                .unwrap()
                .as_str(),
            "https://tr.example.com/.well-known/ssf-configuration/issuer1"
        );
        assert_eq!(
            well_known_url("https://risc-tr.example.com", WELL_KNOWN_RISC)
                .unwrap()
                .as_str(),
            "https://risc-tr.example.com/.well-known/risc-configuration"
        );
    }

    #[test]
    fn validation_flags_http_and_mismatch() {
        let c = TransmitterConfiguration {
            issuer: "http://tr.example.com".into(),
            configuration_endpoint: Some("http://tr.example.com/stream".into()),
            critical_subject_members: Some(vec![]),
            ..Default::default()
        };
        let f = c.validate(Some("https://tr.example.com"), &ValidationOptions::default());
        assert_eq!(f.iter().filter(|x| x.error).count(), 4, "{f:?}");
        let local = TransmitterConfiguration {
            issuer: "http://127.0.0.1:8080".into(),
            ..Default::default()
        };
        let opts = ValidationOptions {
            allow_insecure_localhost: true,
        };
        assert!(local.validate(None, &opts).iter().all(|x| !x.error));
    }
}
