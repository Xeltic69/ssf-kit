//! CLI delivery commands: `ssf push`, `ssf listen` (RFC 8935) and `ssf poll` (RFC 8936),
//! run as real processes against each other and against a recording poll endpoint.

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use axum::Json;
use axum::extract::State;
use axum::routing::post;
use serde_json::{Value, json};

use ssf_kit::{SecEvent, SetBuilder, SetSigner, SubjectId};

const ISS: &str = "https://tr.example.com";

fn token(secret: &[u8], jti: &str) -> String {
    let c = SetBuilder::new(ISS)
        .audience("https://rp.example.com")
        .subject(SubjectId::email("a@example.com"))
        .event(&SecEvent::session_revoked(None))
        .jti(jti)
        .build();
    SetSigner::hs256(secret, None).unwrap().sign(&c).unwrap()
}

/// Run `ssf` to completion: exit code, stdout, stderr.
fn ssf(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_ssf"))
        .args(args)
        .output()
        .expect("run ssf");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn json_lines(s: &str) -> Vec<Value> {
    s.lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON: {l}: {e}")))
        .collect()
}

#[test]
fn push_to_listen_round_trip() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ssf"))
        .args([
            "listen",
            "--addr",
            "127.0.0.1:0",
            "--iss",
            ISS,
            "--hs256-secret",
            "k",
            "--authorization",
            "Bearer s",
            "--count",
            "1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn listen");
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut first = String::new();
    stderr.read_line(&mut first).unwrap();
    let url = first
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap_or_else(|| panic!("no URL in {first:?}"))
        .to_string();
    assert!(url.ends_with("/events"), "{url}");

    let good = token(b"k", "jti-good");
    let forged = token(b"wrong", "jti-forged");
    // The strict endpoint policy blocks http:// and loopback without --allow-local.
    let (code, _, err) = ssf(&["push", &good, &url, "--authorization", "Bearer s"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--allow-local"), "{err}");
    // Wrong Authorization: RFC 8935 400 authentication_failed -> exit 1.
    let (code, out, _) = ssf(&[
        "push",
        &good,
        &url,
        "--allow-local",
        "--authorization",
        "Bearer x",
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("authentication_failed"), "{out}");
    // Bad signature: rejected with invalid_key -> exit 1.
    let (code, out, _) = ssf(&[
        "push",
        &forged,
        &url,
        "--allow-local",
        "--authorization",
        "Bearer s",
    ]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("REJECTED: invalid_key"), "{out}");
    // Valid SET: 202 -> exit 0, and `listen --count 1` exits.
    let (code, out, err) = ssf(&[
        "push",
        &good,
        &url,
        "--allow-local",
        "--authorization",
        "Bearer s",
    ]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("ACCEPTED"), "{out}");

    let status = child.wait().expect("listen exits after --count 1");
    assert_eq!(status.code(), Some(0));
    let mut out = String::new();
    child.stdout.take().unwrap().read_to_string(&mut out).unwrap();
    let lines = json_lines(&out);
    assert_eq!(lines.len(), 3, "{out}");
    assert_eq!(lines[0]["status"], "rejected");
    assert_eq!(lines[0]["err"], "authentication_failed");
    assert_eq!(lines[0]["jti"], Value::Null);
    assert_eq!(lines[1]["status"], "rejected");
    assert_eq!(lines[1]["err"], "invalid_key");
    assert_eq!(lines[1]["jti"], "jti-forged");
    assert_eq!(lines[2]["status"], "accepted");
    assert_eq!(lines[2]["jti"], "jti-good");
    assert_eq!(lines[2]["claims"]["iss"], ISS);
    assert_eq!(lines[2]["token"], good);
}

#[test]
fn listen_rejects_bad_path() {
    let (code, _, err) = ssf(&["listen", "--path", "events", "--iss", ISS, "--hs256-secret", "k"]);
    assert_eq!(code, 2);
    assert!(err.contains("--path"), "{err}");
}

type Requests = Arc<Mutex<Vec<Value>>>;

/// Poll endpoint that records every request body. The first request gets three SETs:
/// a valid one, a valid one under the wrong member name, and a forged one.
async fn mock_poll(State(reqs): State<Requests>, Json(body): Json<Value>) -> Json<Value> {
    let mut g = reqs.lock().unwrap();
    g.push(body);
    if g.len() == 1 {
        Json(json!({
            "sets": {
                "jti-1": token(b"k", "jti-1"),
                "not-the-jti": token(b"k", "jti-2"),
                "jti-3": token(b"wrong", "jti-3"),
            },
            "moreAvailable": true
        }))
    } else {
        Json(json!({ "sets": {} }))
    }
}

async fn poll_server() -> (String, Requests) {
    let reqs: Requests = Arc::default();
    let app = axum::Router::new()
        .route("/poll", post(mock_poll))
        .with_state(reqs.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    (format!("http://{addr}/poll"), reqs)
}

async fn ssf_async(args: Vec<String>) -> (i32, String, String) {
    tokio::task::spawn_blocking(move || {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        ssf(&a)
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn poll_verifies_and_acknowledges() {
    let (url, reqs) = poll_server().await;
    let args = |extra: &[&str]| {
        let mut v: Vec<String> = ["poll", &url, "--iss", ISS, "--hs256-secret", "k"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        v.extend(extra.iter().map(|s| s.to_string()));
        v
    };
    let (code, out, err) = ssf_async(args(&["--max-events", "5", "--ack"])).await;
    assert_eq!(code, 1, "one SET rejected -> exit 1: {out}{err}");
    let lines = json_lines(&out);
    assert_eq!(lines.len(), 3, "{out}");
    let accepted: Vec<&Value> = lines.iter().filter(|l| l["status"] == "accepted").collect();
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0]["jti"], "jti-1");
    let rejected: Vec<String> = lines
        .iter()
        .filter(|l| l["status"] == "rejected")
        .map(|l| format!("{}={}", l["jti"].as_str().unwrap(), l["err"].as_str().unwrap()))
        .collect();
    assert!(
        rejected.contains(&"not-the-jti=invalid_request".to_string()),
        "{rejected:?}"
    );
    assert!(
        rejected.contains(&"jti-3=invalid_key".to_string()),
        "{rejected:?}"
    );
    assert!(err.contains("moreAvailable=true"), "{err}");

    let r = reqs.lock().unwrap().clone();
    assert_eq!(r.len(), 2, "poll + acknowledge-only request: {r:?}");
    assert_eq!(r[0], json!({ "maxEvents": 5, "returnImmediately": true }));
    // RFC 8936 2.4.2 acknowledge-only request.
    assert_eq!(r[1]["maxEvents"], 0);
    assert_eq!(r[1]["returnImmediately"], true);
    assert_eq!(r[1]["ack"], json!(["jti-1"]));
    let errs = r[1]["setErrs"].as_object().unwrap();
    assert_eq!(errs.len(), 2);
    assert_eq!(errs["jti-3"]["err"], "invalid_key");
    assert_eq!(errs["not-the-jti"]["err"], "invalid_request");

    // Without --ack exactly one request is sent; --wait asks for a long poll.
    let (code, out, err) = ssf_async(args(&["--wait"])).await;
    assert_eq!(code, 0, "second poll returns no SETs: {out}{err}");
    assert!(out.is_empty(), "{out}");
    let r = reqs.lock().unwrap().clone();
    assert_eq!(r.len(), 3);
    assert_eq!(r[2], json!({ "returnImmediately": false }));
}

#[test]
fn poll_transport_error_exits_two() {
    // Port 9 (discard) on loopback is closed on CI machines.
    let (code, _, err) = ssf(&[
        "poll",
        "http://127.0.0.1:9/poll",
        "--iss",
        ISS,
        "--hs256-secret",
        "k",
    ]);
    assert_eq!(code, 2, "{err}");
    assert!(err.starts_with("error: poll:"), "{err}");
}
