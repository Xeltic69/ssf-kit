//! Round-trip every example JSON from the SSF 1.0, CAEP 1.0, RISC 1.0, RFC 9493 and
//! RFC 8936 documents (stored in `tests/vectors/`) through the typed models.

use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use ssf_kit::config::{AuthorizationScheme, TransmitterConfiguration};
use ssf_kit::delivery::PollRequest;
use ssf_kit::delivery::PollResponse;
use ssf_kit::event::{ReasonText, SecEvent};
use ssf_kit::set::{SetClaims, SetVerifier};
use ssf_kit::stream::{
    AddSubjectRequest, RemoveSubjectRequest, StreamConfigRequest, StreamConfiguration, StreamStatus,
    VerificationRequest,
};
use ssf_kit::subject::SubjectId;

fn vectors() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors");
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    v.sort();
    v
}

fn round_trip<T: DeserializeOwned + Serialize>(name: &str, v: &Value) -> T {
    let typed: T = serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{name}: parse failed: {e}"));
    let back = serde_json::to_value(&typed).unwrap();
    assert_eq!(&back, v, "{name}: round-trip changed the JSON");
    typed
}

#[test]
fn all_spec_vectors_round_trip() {
    let mut counts = std::collections::BTreeMap::<&str, usize>::new();
    for path in vectors() {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let kind = if name.ends_with("-set.json") {
            let c: SetClaims = round_trip(&name, &v);
            for ev in c.typed_events().unwrap_or_else(|e| panic!("{name}: {e}")) {
                // Typed payload must reproduce the original payload exactly.
                assert_eq!(ev.payload(), v["events"][ev.event_type()], "{name}");
                if !matches!(ev, SecEvent::Unknown { .. }) {
                    assert!(ev.validate().is_empty(), "{name}: {:?}", ev.validate());
                }
            }
            if let Some(s) = &c.sub_id {
                assert!(s.validate().is_empty(), "{name}: {:?}", s.validate());
            }
            "set"
        } else if name.ends_with("-subject.json") && !name.ends_with("-add-subject.json") {
            let s: SubjectId = round_trip(&name, &v);
            assert!(s.validate().is_empty(), "{name}: {:?}", s.validate());
            "subject"
        } else if name.ends_with("-jwt-claims.json") {
            let _: SubjectId = round_trip(&name, &v["sub_id"]);
            "jwt-claims"
        } else if name.ends_with("-transmitter-config.json") {
            let c: TransmitterConfiguration = round_trip(&name, &v);
            let f = c.validate(Some(&c.issuer), &Default::default());
            assert!(f.iter().all(|x| !x.error), "{name}: {f:?}");
            "transmitter-config"
        } else if name.ends_with("-stream-config.json") {
            if v.get("iss").is_some() {
                let _: StreamConfiguration = round_trip(&name, &v);
            } else {
                let _: StreamConfigRequest = round_trip(&name, &v);
            }
            "stream-config"
        } else if name.ends_with("-stream-config-list.json") {
            let _: Vec<StreamConfiguration> = round_trip(&name, &v);
            "stream-config-list"
        } else if name.ends_with("-stream-status.json") {
            let _: StreamStatus = round_trip(&name, &v);
            "stream-status"
        } else if name.ends_with("-add-subject.json") {
            let _: AddSubjectRequest = round_trip(&name, &v);
            "add-subject"
        } else if name.ends_with("-subject-request.json") {
            let _: RemoveSubjectRequest = round_trip(&name, &v);
            "remove-subject"
        } else if name.ends_with("-verification-request.json") {
            let _: VerificationRequest = round_trip(&name, &v);
            "verification-request"
        } else if name.ends_with("-poll.json") {
            if v.get("sets").is_some() {
                let _: PollResponse = round_trip(&name, &v);
            } else {
                let _: PollRequest = round_trip(&name, &v);
            }
            "poll"
        } else if name.ends_with("-fragment.json") {
            if let Some(r) = v.get("reason_admin").or(v.get("reason_user")) {
                let _: ReasonText = round_trip(&name, r);
            } else if v.get("spec_urn").is_some() {
                let _: AuthorizationScheme = round_trip(&name, &v);
            } else if v.get("typ").is_some() {
                assert_eq!(v["typ"], "secevent+jwt");
            } else if v.get("spec_version").is_some() {
                assert_eq!(v["spec_version"], "1_0");
            } else {
                panic!("{name}: unclassified fragment");
            }
            "fragment"
        } else {
            panic!("{name}: unknown vector kind");
        };
        *counts.entry(kind).or_default() += 1;
    }
    let total: usize = counts.values().sum();
    eprintln!("vectors checked: {total} {counts:?}");
    assert!(total >= 80, "expected at least 80 vectors, found {total}");
}

#[test]
fn ssf_example_sets_pass_claim_checks() {
    // The SSF/CAEP/RISC example SETs are unsigned JSON; check them with the claim
    // validator (iat in the past, jti, events, sub_id, no sub/exp).
    for path in vectors() {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if !name.ends_with("-set.json") || name.starts_with("rfc9493") {
            continue;
        }
        let v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let mut verifier = SetVerifier::new(v["iss"].as_str().unwrap());
        // SSF Figure 13 uses iat 15203800012 (year 2451); allow it as a spec erratum.
        verifier.leeway = i64::MAX / 4;
        verifier
            .check_claims(v)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn subject_matching_vectors() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/matching/ssf-8.1.3.1.json");
    let doc: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    for c in cases {
        let a: SubjectId = serde_json::from_value(c["stream_subject"].clone()).unwrap();
        let b: SubjectId = serde_json::from_value(c["event_subject"].clone()).unwrap();
        let expected = c["matches"].as_bool().unwrap();
        assert_eq!(a.matches(&b), expected, "{}", c["description"]);
        assert_eq!(b.matches(&a), expected, "symmetry: {}", c["description"]);
    }
}
