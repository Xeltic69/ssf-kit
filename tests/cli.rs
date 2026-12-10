//! CLI behaviour tests (exit codes).

use std::process::Command;

use ssf_kit::jsonwebtoken::{EncodingKey, Header, encode};
use ssf_kit::{Algorithm, SecEvent, SetBuilder, SetSigner, SubjectId};

fn ssf(args: &[&str]) -> i32 {
    Command::new(env!("CARGO_BIN_EXE_ssf"))
        .args(args)
        .output()
        .expect("run ssf")
        .status
        .code()
        .unwrap_or(-1)
}

fn claims() -> ssf_kit::SetClaims {
    SetBuilder::new("https://tr.example.com")
        .audience("https://rp.example.com")
        .subject(SubjectId::email("a@example.com"))
        .event(&SecEvent::session_revoked(None))
        .txn("t")
        .build()
}

#[test]
fn decode_valid_set_exits_zero() {
    let t = SetSigner::hs256(b"k", None).unwrap().sign(&claims()).unwrap();
    assert_eq!(ssf(&["decode", &t]), 0);
}

#[test]
fn decode_wrong_typ_exits_non_zero() {
    // Regression: the typ problem was printed but the exit code stayed 0.
    let mut h = Header::new(Algorithm::HS256);
    h.typ = Some("JWT".into());
    let t = encode(&h, &claims(), &EncodingKey::from_secret(b"k").unwrap()).unwrap();
    assert_eq!(ssf(&["decode", &t]), 1);
}

#[test]
fn decode_events_array_exits_non_zero() {
    // Regression: claims that do not parse (events as an array) exited 0.
    let mut h = Header::new(Algorithm::HS256);
    h.typ = Some("secevent+jwt".into());
    let body = serde_json::json!({
        "iss": "https://tr.example.com", "jti": "1", "iat": 1, "aud": "x",
        "sub_id": {"format": "opaque", "id": "s"},
        "events": ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]
    });
    let t = encode(&h, &body, &EncodingKey::from_secret(b"k").unwrap()).unwrap();
    assert_eq!(ssf(&["decode", &t]), 1);
}

#[test]
fn verify_exit_codes() {
    let t = SetSigner::hs256(b"k", None).unwrap().sign(&claims()).unwrap();
    assert_eq!(
        ssf(&[
            "verify",
            &t,
            "--iss",
            "https://tr.example.com",
            "--hs256-secret",
            "k"
        ]),
        0
    );
    assert_eq!(
        ssf(&[
            "verify",
            &t,
            "--iss",
            "https://other.example.com",
            "--hs256-secret",
            "k"
        ]),
        1
    );
}
