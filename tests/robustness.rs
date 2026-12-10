//! Robustness: arbitrary and mutated input must produce errors, never panics, and typed
//! models must round-trip whatever they accept.

use proptest::prelude::*;
use serde_json::Value;
use ssf_kit::delivery::{PollRequest, PollResponse};
use ssf_kit::event::SecEvent;
use ssf_kit::set::{SetClaims, SetVerifier, decode_unverified};
use ssf_kit::stream::{StreamConfigRequest, StreamConfiguration};
use ssf_kit::subject::SubjectId;
use ssf_kit::{SetBuilder, SetSigner, TransmitterConfiguration};

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        "\\PC{0,12}".prop_map(Value::from),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            prop::collection::btree_map("[a-z_:/.]{0,10}", inner, 0..5)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

/// A JSON object with keys the spec models actually look at, so that parsing goes deep.
fn spec_shaped_object() -> impl Strategy<Value = Value> {
    let keys = prop::sample::select(vec![
        "format",
        "email",
        "iss",
        "sub",
        "sub_id",
        "aud",
        "jti",
        "iat",
        "txn",
        "events",
        "stream_id",
        "delivery",
        "method",
        "endpoint_url",
        "events_requested",
        "events_supported",
        "events_delivered",
        "status",
        "user",
        "device",
        "session",
        "aliases",
        "id",
        "uri",
        "phone_number",
        "iss_sub",
        "ip-addresses",
        "event_timestamp",
        "reason_admin",
        "ack",
        "setErrs",
        "sets",
        "maxEvents",
    ]);
    prop::collection::btree_map(keys.prop_map(String::from), json_value(), 0..8)
        .prop_map(|m| Value::Object(m.into_iter().collect()))
}

fn any_json() -> impl Strategy<Value = Value> {
    prop_oneof![json_value(), spec_shaped_object()]
}

/// Parse `v` as `T`; whatever is accepted must serialise and parse back to the same value.
fn stable<T: serde::de::DeserializeOwned + serde::Serialize + PartialEq + std::fmt::Debug>(v: &Value) {
    if let Ok(t) = serde_json::from_value::<T>(v.clone()) {
        let back = serde_json::to_value(&t).expect("accepted value must serialise");
        let again: T = serde_json::from_value(back).expect("serialised value must parse");
        assert_eq!(t, again);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn json_models_never_panic_and_are_stable(v in any_json()) {
        stable::<SubjectId>(&v);
        stable::<SetClaims>(&v);
        stable::<StreamConfiguration>(&v);
        stable::<StreamConfigRequest>(&v);
        stable::<TransmitterConfiguration>(&v);
        stable::<PollRequest>(&v);
        stable::<PollResponse>(&v);
        if let Ok(c) = serde_json::from_value::<SetClaims>(v.clone()) {
            let _ = c.typed_events();
        }
        if let Some(obj) = v.as_object() {
            for (k, p) in obj {
                let _ = SecEvent::from_parts(k, p.clone());
            }
        }
    }

    #[test]
    fn subject_matching_is_reflexive_and_total(a in any_json(), b in any_json()) {
        if let (Ok(a), Ok(b)) = (
            serde_json::from_value::<SubjectId>(a),
            serde_json::from_value::<SubjectId>(b),
        ) {
            prop_assert!(a.matches(&a));
            let _ = a.matches(&b);
            let _ = b.matches(&a);
        }
    }

    #[test]
    fn verifier_and_decoder_never_panic_on_garbage(token in "\\PC{0,200}") {
        let v = SetVerifier::new("https://tr.example.com")
            .with_audience(["https://rp.example.com"])
            .with_hs256(b"key")
            .unwrap();
        prop_assert!(v.verify(&token).is_err());
        let _ = decode_unverified(&token);
    }

    #[test]
    fn verifier_never_panics_on_dotted_base64_junk(
        h in "[A-Za-z0-9_-]{0,80}", p in "[A-Za-z0-9_=-]{0,200}", s in "[A-Za-z0-9_-]{0,60}"
    ) {
        let v = SetVerifier::new("https://tr.example.com")
            .with_audience(["https://rp.example.com"])
            .with_hs256(b"key")
            .unwrap();
        let token = format!("{h}.{p}.{s}");
        prop_assert!(v.verify(&token).is_err());
        let _ = decode_unverified(&token);
    }

    /// Flipping any single character of a valid SET must make verification fail.
    #[test]
    fn tampered_set_is_rejected(idx in 0usize..400, repl in prop::sample::select(vec!['A', 'x', '0', '-', '.', '_'])) {
        let signer = SetSigner::hs256(b"key", None).unwrap();
        let claims = SetBuilder::new("https://tr.example.com")
            .audience("https://rp.example.com")
            .subject(SubjectId::email("a@example.com"))
            .event(&SecEvent::session_revoked(Some(1)))
            .build();
        let token = signer.sign(&claims).unwrap();
        let verifier = SetVerifier::new("https://tr.example.com")
            .with_audience(["https://rp.example.com"])
            .with_hs256(b"key")
            .unwrap();
        prop_assert!(verifier.verify(&token).is_ok());
        let mut chars: Vec<char> = token.chars().collect();
        let i = idx % chars.len();
        prop_assume!(chars[i] != repl);
        chars[i] = repl;
        let tampered: String = chars.into_iter().collect();
        if let Ok(v) = verifier.verify(&tampered) {
            // Base64url padding bits in the last char of a segment do not change the decoded bytes;
            // accept only if the verified content is identical.
            prop_assert_eq!(v.claims, claims);
        }
    }

    /// Same tamper check for the asymmetric algorithms (RS256 and ES256, test keys from `tests/keys`).
    #[test]
    fn tampered_asymmetric_set_is_rejected(
        idx in 0usize..600,
        repl in prop::sample::select(vec!['A', 'x', '0', '-', '.', '_']),
        use_rsa in any::<bool>(),
    ) {
        let (alg, private, public): (jsonwebtoken::Algorithm, &[u8], &[u8]) = if use_rsa {
            (
                jsonwebtoken::Algorithm::RS256,
                include_bytes!("keys/rs256-private.pem"),
                include_bytes!("keys/rs256-public.pem"),
            )
        } else {
            (
                jsonwebtoken::Algorithm::ES256,
                include_bytes!("keys/es256-private.pem"),
                include_bytes!("keys/es256-public.pem"),
            )
        };
        let signer = SetSigner::from_pem(alg, private, None).unwrap();
        let claims = SetBuilder::new("https://tr.example.com")
            .audience("https://rp.example.com")
            .subject(SubjectId::email("a@example.com"))
            .event(&SecEvent::session_revoked(Some(1)))
            .build();
        let token = signer.sign(&claims).unwrap();
        let verifier = SetVerifier::new("https://tr.example.com")
            .with_audience(["https://rp.example.com"])
            .with_pem(alg, public, None)
            .unwrap();
        prop_assert!(verifier.verify(&token).is_ok());
        let mut chars: Vec<char> = token.chars().collect();
        let i = idx % chars.len();
        prop_assume!(chars[i] != repl);
        chars[i] = repl;
        let tampered: String = chars.into_iter().collect();
        if let Ok(v) = verifier.verify(&tampered) {
            // Only base64url padding bits (no change to the decoded bytes) may slip through.
            prop_assert_eq!(v.claims, claims);
        }
    }
}
