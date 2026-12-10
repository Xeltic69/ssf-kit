//! Subject identifiers (RFC 9493) and SSF subject members (SSF 1.0 Section 3).
//!
//! [`SubjectId`] covers every format registered by RFC 9493 (`account`, `email`,
//! `iss_sub`, `opaque`, `phone_number`, `did`, `uri`, `aliases`), the three formats
//! added by SSF 1.0 Section 3.5 (`jwt_id`, `saml_assertion_id`, `ip-addresses`),
//! the SSF Complex Subject (`complex`), and any proprietary format (kept verbatim).

use std::collections::BTreeMap;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

/// A Subject Identifier or Complex Subject as used in `sub_id` and in
/// stream management requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubjectId {
    /// RFC 9493 3.2.1 `account`: an `acct:` URI.
    Account { uri: String },
    /// RFC 9493 3.2.2 `email`.
    Email { email: String },
    /// RFC 9493 3.2.3 `iss_sub`.
    IssSub { iss: String, sub: String },
    /// RFC 9493 3.2.4 `opaque`.
    Opaque { id: String },
    /// RFC 9493 3.2.5 `phone_number` (E.164).
    PhoneNumber { phone_number: String },
    /// RFC 9493 3.2.6 `did`.
    Did { url: String },
    /// RFC 9493 3.2.7 `uri`.
    Uri { uri: String },
    /// RFC 9493 3.2.8 `aliases`: one or more identifiers of the same entity.
    Aliases { identifiers: Vec<SubjectId> },
    /// SSF 1.0 3.5.1 `jwt_id`.
    JwtId { iss: String, jti: String },
    /// SSF 1.0 3.5.2 `saml_assertion_id`.
    SamlAssertionId { issuer: String, assertion_id: String },
    /// SSF 1.0 3.5.3 `ip-addresses`.
    IpAddresses { ip_addresses: Vec<String> },
    /// SSF 1.0 3.3 Complex Subject (`"format": "complex"`).
    Complex(ComplexSubject),
    /// Any other (proprietary or future) format. All members except `format` are kept.
    Other {
        format: String,
        members: Map<String, Value>,
    },
}

/// SSF 1.0 Section 3.3 Complex Subject. Every member refers to the same principal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComplexSubject {
    /// Members keyed by name (`user`, `device`, `session`, `application`, `tenant`,
    /// `org_unit`, `group`, or any additional name). Each name appears at most once.
    pub members: BTreeMap<String, SubjectId>,
}

/// Member names defined by SSF 1.0 Section 3.3.
pub const COMPLEX_MEMBER_NAMES: [&str; 7] = [
    "user",
    "device",
    "session",
    "application",
    "tenant",
    "org_unit",
    "group",
];

impl ComplexSubject {
    /// Empty complex subject.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder-style insert of a member.
    pub fn with(mut self, name: impl Into<String>, id: SubjectId) -> Self {
        self.members.insert(name.into(), id);
        self
    }

    /// Get a member by name.
    pub fn get(&self, name: &str) -> Option<&SubjectId> {
        self.members.get(name)
    }

    /// SSF 1.0 Section 8.1.3.1: two complex subjects match if, for every field,
    /// the field is undefined in either subject or identical in both.
    pub fn matches(&self, other: &ComplexSubject) -> bool {
        self.members.iter().all(|(name, mine)| match other.members.get(name) {
            None => true,
            Some(theirs) => mine.matches(theirs),
        })
    }
}

impl SubjectId {
    /// Convenience constructor for an `email` identifier.
    pub fn email(email: impl Into<String>) -> Self {
        SubjectId::Email { email: email.into() }
    }

    /// Convenience constructor for an `opaque` identifier.
    pub fn opaque(id: impl Into<String>) -> Self {
        SubjectId::Opaque { id: id.into() }
    }

    /// Convenience constructor for an `iss_sub` identifier.
    pub fn iss_sub(iss: impl Into<String>, sub: impl Into<String>) -> Self {
        SubjectId::IssSub {
            iss: iss.into(),
            sub: sub.into(),
        }
    }

    /// Convenience constructor for a `phone_number` identifier.
    pub fn phone_number(phone_number: impl Into<String>) -> Self {
        SubjectId::PhoneNumber {
            phone_number: phone_number.into(),
        }
    }

    /// The `format` value of this identifier.
    pub fn format(&self) -> &str {
        match self {
            SubjectId::Account { .. } => "account",
            SubjectId::Email { .. } => "email",
            SubjectId::IssSub { .. } => "iss_sub",
            SubjectId::Opaque { .. } => "opaque",
            SubjectId::PhoneNumber { .. } => "phone_number",
            SubjectId::Did { .. } => "did",
            SubjectId::Uri { .. } => "uri",
            SubjectId::Aliases { .. } => "aliases",
            SubjectId::JwtId { .. } => "jwt_id",
            SubjectId::SamlAssertionId { .. } => "saml_assertion_id",
            SubjectId::IpAddresses { .. } => "ip-addresses",
            SubjectId::Complex(_) => "complex",
            SubjectId::Other { format, .. } => format,
        }
    }

    /// Whether this is a Complex Subject.
    pub fn is_complex(&self) -> bool {
        matches!(self, SubjectId::Complex(_))
    }

    /// Subject matching used for routing events to streams.
    ///
    /// * Simple subjects match if they are exactly identical (SSF 1.0 8.1.3.1).
    /// * Complex subjects match per the wildcard rule of SSF 1.0 8.1.3.1.
    /// * `aliases` matches if any alias matches the other side (documented assumption).
    /// * Simple vs complex: matches if the complex subject contains an identical member
    ///   (documented assumption; SSF 1.0 does not define this case).
    pub fn matches(&self, other: &SubjectId) -> bool {
        match (self, other) {
            (SubjectId::Complex(a), SubjectId::Complex(b)) => a.matches(b),
            (SubjectId::Aliases { identifiers }, o) => identifiers.iter().any(|i| i.matches(o)),
            (s, SubjectId::Aliases { identifiers }) => identifiers.iter().any(|i| s.matches(i)),
            (SubjectId::Complex(c), s) | (s, SubjectId::Complex(c)) => {
                c.members.values().any(|m| m.matches(s))
            }
            (a, b) => a == b,
        }
    }

    /// Check the structural MUSTs of RFC 9493 and SSF 1.0 Section 3.
    ///
    /// Returns a list of human-readable problems (empty if valid).
    pub fn validate(&self) -> Vec<String> {
        let mut problems = Vec::new();
        self.validate_into(&mut problems, "", false);
        problems
    }

    fn validate_into(&self, out: &mut Vec<String>, path: &str, in_container: bool) {
        let mut req = |name: &str, v: &str| {
            if v.is_empty() {
                out.push(format!("{path}{}: member `{name}` must not be empty", self.format()));
            }
        };
        match self {
            SubjectId::Account { uri } => {
                req("uri", uri);
                if !uri.is_empty() && !uri.starts_with("acct:") {
                    out.push(format!("{path}account: `uri` must be an acct: URI"));
                }
            }
            SubjectId::Email { email } => req("email", email),
            SubjectId::IssSub { iss, sub } => {
                req("iss", iss);
                req("sub", sub);
            }
            SubjectId::Opaque { id } => req("id", id),
            SubjectId::PhoneNumber { phone_number } => req("phone_number", phone_number),
            SubjectId::Did { url } => req("url", url),
            SubjectId::Uri { uri } => req("uri", uri),
            SubjectId::JwtId { iss, jti } => {
                req("iss", iss);
                req("jti", jti);
            }
            SubjectId::SamlAssertionId {
                issuer,
                assertion_id,
            } => {
                req("issuer", issuer);
                req("assertion_id", assertion_id);
            }
            SubjectId::IpAddresses { ip_addresses } => {
                for ip in ip_addresses {
                    if ip.parse::<std::net::IpAddr>().is_err() {
                        out.push(format!("{path}ip-addresses: `{ip}` is not an IP address"));
                    }
                }
            }
            SubjectId::Aliases { identifiers } => {
                if identifiers.is_empty() {
                    out.push(format!("{path}aliases: `identifiers` must not be empty"));
                }
                for (i, id) in identifiers.iter().enumerate() {
                    if matches!(id, SubjectId::Aliases { .. }) {
                        out.push(format!("{path}aliases: aliases must not be nested"));
                    }
                    id.validate_into(out, &format!("{path}aliases[{i}]."), true);
                }
            }
            SubjectId::Complex(c) => {
                if in_container {
                    out.push(format!("{path}complex: complex subjects must not be nested"));
                }
                if c.members.is_empty() {
                    out.push(format!("{path}complex: needs at least one member"));
                }
                for (name, id) in &c.members {
                    id.validate_into(out, &format!("{path}{name}."), true);
                }
            }
            SubjectId::Other { .. } => {}
        }
    }

    fn to_map(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("format".into(), Value::String(self.format().to_string()));
        let mut put = |k: &str, v: &str| {
            m.insert(k.to_string(), Value::String(v.to_string()));
        };
        match self {
            SubjectId::Account { uri } | SubjectId::Uri { uri } => put("uri", uri),
            SubjectId::Email { email } => put("email", email),
            SubjectId::IssSub { iss, sub } => {
                put("iss", iss);
                put("sub", sub);
            }
            SubjectId::Opaque { id } => put("id", id),
            SubjectId::PhoneNumber { phone_number } => put("phone_number", phone_number),
            SubjectId::Did { url } => put("url", url),
            SubjectId::JwtId { iss, jti } => {
                put("iss", iss);
                put("jti", jti);
            }
            SubjectId::SamlAssertionId {
                issuer,
                assertion_id,
            } => {
                put("issuer", issuer);
                put("assertion_id", assertion_id);
            }
            SubjectId::IpAddresses { ip_addresses } => {
                m.insert(
                    "ip-addresses".into(),
                    Value::Array(ip_addresses.iter().cloned().map(Value::String).collect()),
                );
            }
            SubjectId::Aliases { identifiers } => {
                m.insert(
                    "identifiers".into(),
                    Value::Array(identifiers.iter().map(|i| Value::Object(i.to_map())).collect()),
                );
            }
            SubjectId::Complex(c) => {
                for (k, v) in &c.members {
                    m.insert(k.clone(), Value::Object(v.to_map()));
                }
            }
            SubjectId::Other { members, .. } => {
                for (k, v) in members {
                    m.insert(k.clone(), v.clone());
                }
            }
        }
        m
    }

    /// Parse from a JSON object.
    ///
    /// For compatibility with Google's RISC transmitter (RISC 1.0 Section 3.1), a
    /// `subject_type` member is accepted when `format` is absent.
    pub fn from_map(mut m: Map<String, Value>) -> Result<Self, String> {
        let format = match m.remove("format").or_else(|| m.remove("subject_type")) {
            Some(Value::String(s)) => s,
            Some(_) => return Err("`format` must be a string".into()),
            None => return Err("missing `format` member".into()),
        };
        let mut take = |k: &str| -> Result<String, String> {
            match m.remove(k) {
                Some(Value::String(s)) => Ok(s),
                Some(_) => Err(format!("`{k}` must be a string")),
                None => Err(format!("format `{format}` requires member `{k}`")),
            }
        };
        Ok(match format.as_str() {
            "account" => SubjectId::Account { uri: take("uri")? },
            "email" => SubjectId::Email {
                email: take("email")?,
            },
            "iss_sub" => SubjectId::IssSub {
                iss: take("iss")?,
                sub: take("sub")?,
            },
            "opaque" => SubjectId::Opaque { id: take("id")? },
            "phone_number" => SubjectId::PhoneNumber {
                phone_number: take("phone_number")?,
            },
            "did" => SubjectId::Did { url: take("url")? },
            "uri" => SubjectId::Uri { uri: take("uri")? },
            "jwt_id" => SubjectId::JwtId {
                iss: take("iss")?,
                jti: take("jti")?,
            },
            "saml_assertion_id" => SubjectId::SamlAssertionId {
                issuer: take("issuer")?,
                assertion_id: take("assertion_id")?,
            },
            "ip-addresses" => {
                let arr = match m.remove("ip-addresses") {
                    Some(Value::Array(a)) => a,
                    _ => return Err("`ip-addresses` must be an array of strings".into()),
                };
                let ip_addresses = arr
                    .into_iter()
                    .map(|v| match v {
                        Value::String(s) => Ok(s),
                        _ => Err("`ip-addresses` must be an array of strings".to_string()),
                    })
                    .collect::<Result<_, _>>()?;
                SubjectId::IpAddresses { ip_addresses }
            }
            "aliases" => {
                let arr = match m.remove("identifiers") {
                    Some(Value::Array(a)) => a,
                    _ => return Err("`identifiers` must be an array".into()),
                };
                let identifiers = arr
                    .into_iter()
                    .map(|v| match v {
                        Value::Object(o) => SubjectId::from_map(o),
                        _ => Err("alias must be an object".to_string()),
                    })
                    .collect::<Result<_, _>>()?;
                SubjectId::Aliases { identifiers }
            }
            "complex" => {
                let mut members = BTreeMap::new();
                for (k, v) in m {
                    match v {
                        Value::Object(o) => {
                            members.insert(k, SubjectId::from_map(o)?);
                        }
                        _ => return Err(format!("complex member `{k}` must be an object")),
                    }
                }
                SubjectId::Complex(ComplexSubject { members })
            }
            _ => SubjectId::Other { format, members: m },
        })
    }
}

impl Serialize for SubjectId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.to_map().serialize(s)
    }
}

impl<'de> Deserialize<'de> for SubjectId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let m = Map::<String, Value>::deserialize(d)?;
        SubjectId::from_map(m).map_err(D::Error::custom)
    }
}

impl From<ComplexSubject> for SubjectId {
    fn from(c: ComplexSubject) -> Self {
        SubjectId::Complex(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn complex_matching_rules() {
        let a = ComplexSubject::new().with("user", SubjectId::email("a@example.com"));
        let b = ComplexSubject::new()
            .with("user", SubjectId::email("a@example.com"))
            .with("tenant", SubjectId::opaque("t1"));
        assert!(a.matches(&b) && b.matches(&a));
        let c = ComplexSubject::new().with("user", SubjectId::email("b@example.com"));
        assert!(!a.matches(&c));
    }

    #[test]
    fn simple_in_complex_and_aliases() {
        let user = SubjectId::email("a@example.com");
        let cx: SubjectId = ComplexSubject::new()
            .with("user", user.clone())
            .with("session", SubjectId::opaque("s1"))
            .into();
        assert!(user.matches(&cx));
        let al = SubjectId::Aliases {
            identifiers: vec![SubjectId::phone_number("+1"), user.clone()],
        };
        assert!(al.matches(&user) && user.matches(&al));
        assert!(!SubjectId::email("x@example.com").matches(&cx));
    }

    #[test]
    fn validation_catches_nesting_and_empties() {
        let nested = SubjectId::Aliases {
            identifiers: vec![SubjectId::Aliases {
                identifiers: vec![],
            }],
        };
        let p = nested.validate();
        assert!(p.iter().any(|s| s.contains("nested")), "{p:?}");
        assert!(!SubjectId::email("").validate().is_empty());
        let bad_ip = SubjectId::IpAddresses {
            ip_addresses: vec!["10.0.0.1".into(), "nope".into()],
        };
        assert_eq!(bad_ip.validate().len(), 1);
    }

    #[test]
    fn google_subject_type_compat_and_unknown_format() {
        let s: SubjectId =
            serde_json::from_value(json!({"subject_type": "email", "email": "a@b.c"})).unwrap();
        assert_eq!(s, SubjectId::email("a@b.c"));
        let v = json!({"format": "catalog_item", "catalog_id": "c0384/winter/2354122"});
        let o: SubjectId = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(o.format(), "catalog_item");
        assert_eq!(serde_json::to_value(&o).unwrap(), v);
        assert!(serde_json::from_value::<SubjectId>(json!({"format": "email"})).is_err());
    }
}
