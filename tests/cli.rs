//! CLI behaviour tests (exit codes).
//!
//! Exit status contract: 0 = valid / success, 1 = checked input is invalid, 2 = usage,
//! input or I/O error. A Rust panic exits with 101, which must never happen.

use std::process::{Command, Stdio};

use proptest::prelude::*;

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

/// Exit code and stderr.
fn ssf_err(args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_ssf"))
        .args(args)
        .output()
        .expect("run ssf");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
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

const GEN: &[&str] = &[
    "generate",
    "--iss",
    "https://tr.example.com",
    "--aud",
    "x",
    "--sub-email",
    "a@example.com",
    "--hs256-secret",
    "k",
];

#[test]
fn generate_rejects_non_object_payload_without_panicking() {
    // Regression: `--payload '[1]'` for session-revoked panicked (exit 101) while adding
    // `event_timestamp` to a JSON array.
    for (event, payload) in [
        ("session-revoked", "[1]"),
        ("session-revoked", "\"x\""),
        ("session-revoked", "5"),
        ("credential-change", "null"),
        ("session-revoked", "{"),
    ] {
        let mut args = GEN.to_vec();
        args.extend(["--event", event, "--payload", payload]);
        let (code, err) = ssf_err(&args);
        assert_eq!(code, 2, "{event} {payload}: {err}");
        assert!(err.starts_with("error: --payload"), "{err}");
    }
}

#[test]
fn generate_rejects_unknown_short_event_name() {
    let mut args = GEN.to_vec();
    args.extend(["--event", "no-such-event"]);
    let (code, err) = ssf_err(&args);
    assert_eq!(code, 2);
    assert!(err.contains("unknown event type"), "{err}");
}

#[test]
fn unreadable_tokens_give_clear_errors() {
    for (arg, needle) in [
        ("", "empty"),
        ("   ", "empty"),
        ("no-such-file", "neither an existing file nor a compact JWS"),
        ("a.b", "not a compact JWS"),
    ] {
        let (code, err) = ssf_err(&["decode", arg]);
        assert_eq!(code, 2, "{arg:?}: {err}");
        assert!(err.contains(needle), "{arg:?}: {err}");
        assert!(!err.contains("InvalidToken"), "{err}");
    }
}

#[test]
fn bad_key_material_gives_clear_error() {
    let mut args = GEN[..7].to_vec();
    args.extend(["--key", "Cargo.toml"]);
    let (code, err) = ssf_err(&args);
    assert_eq!(code, 2);
    assert!(
        err.starts_with("error: key error: ") && !err.contains("InvalidKeyFormat"),
        "{err}"
    );
}

#[test]
fn max_age_must_be_non_negative() {
    let t = SetSigner::hs256(b"k", None).unwrap().sign(&claims()).unwrap();
    let base = [
        "verify",
        &t,
        "--iss",
        "https://tr.example.com",
        "--hs256-secret",
        "k",
    ];
    let mut ok = base.to_vec();
    ok.extend(["--max-age", "18446744073709551615"]);
    assert_eq!(ssf(&ok), 0);
    let mut neg = base.to_vec();
    neg.push("--max-age=-1");
    assert_eq!(ssf(&neg), 2);
}

#[test]
fn closed_stdout_does_not_panic() {
    // Regression: `println!` panics when stdout is a closed pipe (e.g. `ssf decode ... | head -1`
    // on Unix, where Rust ignores SIGPIPE). The exit status must still reflect the result.
    let t = SetSigner::hs256(b"k", None).unwrap().sign(&claims()).unwrap();
    for (args, want) in [(vec!["decode", t.as_str()], 0), (vec!["events"], 0)] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ssf"))
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn ssf");
        drop(child.stdout.take());
        let o = child.wait_with_output().expect("wait ssf");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!err.contains("panicked"), "{args:?}: {err}");
        assert_eq!(o.status.code(), Some(want), "{args:?}: {err}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    /// Garbage tokens and mutated SETs never crash the CLI: the exit status is 1 or 2.
    #[test]
    fn cli_never_panics_on_garbage(
        junk in "[A-Za-z0-9_.=-]{0,120}",
        idx in 0usize..300,
        cmd in prop::sample::select(vec!["decode", "verify"]),
    ) {
        let t = SetSigner::hs256(b"k", None).unwrap().sign(&claims()).unwrap();
        let mut mutated: Vec<char> = t.chars().collect();
        let i = idx % mutated.len();
        mutated[i] = if mutated[i] == 'A' { 'B' } else { 'A' };
        let mutated: String = mutated.into_iter().collect();
        for token in [junk.as_str(), mutated.as_str()] {
            if token.is_empty() || token.starts_with('-') {
                continue;
            }
            let args: Vec<&str> = if cmd == "decode" {
                vec!["decode", token]
            } else {
                vec!["verify", token, "--iss", "https://tr.example.com", "--hs256-secret", "k"]
            };
            let (code, err) = ssf_err(&args);
            prop_assert!(!err.contains("panicked"), "{args:?}: {err}");
            prop_assert!((0..=2).contains(&code), "{args:?}: exit {code}: {err}");
        }
    }
}

/// Exit code and stdout parsed as one JSON document.
fn ssf_json(args: &[&str]) -> (i32, serde_json::Value) {
    let o = Command::new(env!("CARGO_BIN_EXE_ssf"))
        .args(args)
        .output()
        .expect("run ssf");
    let out = String::from_utf8_lossy(&o.stdout);
    let v = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{args:?}: not JSON ({e}): {out}"));
    (o.status.code().unwrap_or(-1), v)
}

#[test]
fn json_output_for_decode_and_verify() {
    let t = SetSigner::hs256(b"k", None).unwrap().sign(&claims()).unwrap();
    let (code, v) = ssf_json(&["decode", &t, "--json"]);
    assert_eq!(code, 0);
    assert_eq!(v["valid"], true);
    assert_eq!(v["signature_verified"], false);
    assert_eq!(v["header"]["typ"], "secevent+jwt");
    assert_eq!(v["claims"]["iss"], "https://tr.example.com");
    assert_eq!(v["problems"], serde_json::json!([]));
    assert!(
        v["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n.as_str().unwrap().starts_with("event: "))
    );

    let mut h = Header::new(Algorithm::HS256);
    h.typ = Some("JWT".into());
    let bad = encode(&h, &claims(), &EncodingKey::from_secret(b"k").unwrap()).unwrap();
    let (code, v) = ssf_json(&["decode", &bad, "--json"]);
    assert_eq!(code, 1);
    assert_eq!(v["valid"], false);
    assert!(v["problems"][0].as_str().unwrap().contains("typ header"), "{v}");

    let base = ["verify", t.as_str(), "--iss", "https://tr.example.com", "--json"];
    let (code, v) = ssf_json(&[&base[..], &["--hs256-secret", "k"]].concat());
    assert_eq!(code, 0);
    assert_eq!(v["valid"], true);
    assert_eq!(v["error"], serde_json::Value::Null);
    assert_eq!(v["claims"]["txn"], "t");
    let (code, v) = ssf_json(&[&base[..], &["--hs256-secret", "other"]].concat());
    assert_eq!(code, 1);
    assert_eq!(v["valid"], false);
    assert_eq!(v["error"]["err"], "invalid_key");
    // Unverified claims are still shown to help find the cause.
    assert_eq!(v["claims"]["iss"], "https://tr.example.com");
}
