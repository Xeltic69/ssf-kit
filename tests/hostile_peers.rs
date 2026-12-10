//! Hostile or broken HTTP peers: every client in the crate must fail fast with a clear
//! error on oversized or endless response bodies instead of buffering them, and the
//! poll receiver must not acknowledge a SET under a member name that is not its `jti`.
//!
//! The peer is a raw TCP server so responses can lie about `Content-Length` or never end.

use std::time::{Duration, Instant};

use serde_json::json;
use ssf_kit::client::{ClientError, MAX_RESPONSE_BYTES, TransmitterClient, fetch_configuration, fetch_jwks};
use ssf_kit::config::ValidationOptions;
use ssf_kit::delivery::poll::{PollClient, PollError, PollingReceiver};
use ssf_kit::delivery::push::PushClient;
use ssf_kit::delivery::{EndpointPolicy, PushError, SetReceiver};
use ssf_kit::{SetBuilder, SetSigner, SetVerifier, SubjectId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// What the fake peer answers.
#[derive(Clone)]
enum Reply {
    /// Status line and JSON body with a correct `Content-Length`.
    Fixed(u16, String),
    /// Announces a huge `Content-Length` and sends only a few bytes.
    HugeLength(u16),
    /// Chunked body that never ends (until the client hangs up).
    Endless(u16),
}

/// Read one HTTP/1.1 request (headers plus `Content-Length` body) and return its body.
async fn read_request(s: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = s.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0);
            while buf.len() < end + 4 + len {
                let n = s.read(&mut tmp).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            return Some(String::from_utf8_lossy(&buf[end + 4..end + 4 + len]).into_owned());
        }
    }
}

async fn answer(s: &mut TcpStream, reply: Reply) {
    match reply {
        Reply::Fixed(status, body) => {
            let head = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(body.as_bytes()).await;
        }
        Reply::HugeLength(status) => {
            let head = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: 1099511627776\r\n\r\n{{\"a\":"
            );
            let _ = s.write_all(head.as_bytes()).await;
            // Keep the connection open; a client that waits for the body would hang.
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
        Reply::Endless(status) => {
            let head = format!(
                "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n"
            );
            if s.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let chunk = format!("{:x}\r\n{}\r\n", 64 * 1024, "[".repeat(64 * 1024));
            while s.write_all(chunk.as_bytes()).await.is_ok() {}
        }
    }
    let _ = s.shutdown().await;
}

/// Start a peer that answers the given replies in order (the last one repeats) and
/// reports each request body on the returned channel.
async fn peer(replies: Vec<Reply>) -> (String, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut i = 0;
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let reply = replies[i.min(replies.len() - 1)].clone();
            i += 1;
            let tx = tx.clone();
            tokio::spawn(async move {
                if let Some(body) = read_request(&mut s).await {
                    let _ = tx.send(body);
                    answer(&mut s, reply).await;
                }
            });
        }
    });
    (base, rx)
}

/// Fail the test if `f` takes longer than a few seconds (the clients' own timeouts are
/// 5 to 120 seconds, so finishing early proves the limit, not the timeout, stopped it).
async fn fast<T>(f: impl std::future::Future<Output = T>) -> T {
    let start = Instant::now();
    let out = tokio::time::timeout(Duration::from_secs(4), f)
        .await
        .expect("client must give up on an oversized body quickly");
    assert!(start.elapsed() < Duration::from_secs(4));
    out
}

fn assert_too_large(msg: &str) {
    assert!(msg.contains("exceeds the limit"), "unexpected error: {msg}");
}

#[tokio::test]
async fn jwks_fetch_rejects_oversized_and_endless_bodies() {
    for reply in [Reply::HugeLength(200), Reply::Endless(200)] {
        let (base, _rx) = peer(vec![reply]).await;
        let err = fast(fetch_jwks(&format!("{base}/jwks"))).await.unwrap_err();
        assert!(matches!(err, ClientError::Transport(_)), "{err:?}");
        assert_too_large(&err.to_string());
    }
    // A body of exactly the limit is still read (and then fails as JSON, not as size).
    let (base, _rx) = peer(vec![Reply::Fixed(200, " ".repeat(MAX_RESPONSE_BYTES))]).await;
    let err = fast(fetch_jwks(&format!("{base}/jwks"))).await.unwrap_err();
    assert!(matches!(err, ClientError::Decode(_)), "{err:?}");
}

#[tokio::test]
async fn configuration_fetch_rejects_endless_bodies_and_cuts_error_bodies() {
    let opts = ValidationOptions {
        allow_insecure_localhost: true,
    };
    let (base, _rx) = peer(vec![Reply::Endless(200)]).await;
    let err = fast(fetch_configuration(&base, false, &opts)).await.unwrap_err();
    assert_too_large(&err.to_string());

    // An endless error body is cut to its first bytes without reading the rest.
    let (base, _rx) = peer(vec![Reply::Endless(500)]).await;
    match fast(fetch_configuration(&base, false, &opts)).await.unwrap_err() {
        ClientError::Status { status, body } => {
            assert_eq!(status, 500);
            assert!(!body.is_empty() && body.len() <= 500, "{}", body.len());
        }
        e => panic!("expected Status, got {e:?}"),
    }

    // Non-UTF-8 bodies are a decode error, not a panic.
    let (base, _rx) = peer(vec![Reply::Fixed(
        200,
        String::from_utf8_lossy(&[0xff, 0xfe]).into(),
    )])
    .await;
    assert!(fast(fetch_configuration(&base, false, &opts)).await.is_err());
}

#[tokio::test]
async fn management_client_rejects_endless_bodies() {
    let (base, _rx) = peer(vec![Reply::Endless(200)]).await;
    let config = serde_json::from_value(json!({
        "issuer": base,
        "configuration_endpoint": format!("{base}/streams"),
        "status_endpoint": format!("{base}/status"),
    }))
    .unwrap();
    let client = TransmitterClient::from_configuration(config, None);
    let err = fast(client.get_status("s1")).await.unwrap_err();
    assert_too_large(&err.to_string());
    let err = fast(client.list_streams()).await.unwrap_err();
    assert_too_large(&err.to_string());
}

#[tokio::test]
async fn poll_client_enforces_its_response_limit() {
    let (base, _rx) = peer(vec![Reply::Endless(200)]).await;
    let err = fast(PollClient::new(base, None).poll(&Default::default()))
        .await
        .unwrap_err();
    assert!(matches!(err, PollError::Transport(_)), "{err:?}");
    assert_too_large(&err.to_string());

    let body = json!({"sets": {"a": "x".repeat(1000)}}).to_string();
    let (base, _rx) = peer(vec![Reply::Fixed(200, body.clone())]).await;
    let small = PollClient::new(base.clone(), None).with_max_response_bytes(body.len() - 1);
    assert_too_large(
        &fast(small.poll(&Default::default()))
            .await
            .unwrap_err()
            .to_string(),
    );
    let exact = PollClient::new(base, None).with_max_response_bytes(body.len());
    assert_eq!(fast(exact.poll(&Default::default())).await.unwrap().sets.len(), 1);
}

#[tokio::test]
async fn push_client_does_not_buffer_an_endless_error_body() {
    let (base, _rx) = peer(vec![Reply::Endless(400)]).await;
    let client = PushClient::with_policy(EndpointPolicy::allow_local_development());
    let err = fast(client.push(&format!("{base}/push"), None, "a.b.c"))
        .await
        .unwrap_err();
    assert!(matches!(err, PushError::Http(400)), "{err:?}");
}

const ISS: &str = "https://tx.example.com";
const AUD: &str = "https://rx.example.com";

fn signed(jti: &str) -> String {
    let signer = SetSigner::hs256(b"0123456789abcdef0123456789abcdef", None).unwrap();
    let claims = SetBuilder::new(ISS)
        .audience(AUD)
        .jti(jti)
        .subject(SubjectId::email("alice@example.com"))
        .event(
            &ssf_kit::SecEvent::from_parts(
                ssf_kit::event::uri::SESSION_REVOKED,
                json!({"event_timestamp": 1}),
            )
            .unwrap(),
        )
        .build();
    signer.sign(&claims).unwrap()
}

#[tokio::test]
async fn poll_member_name_must_match_the_sets_jti() {
    // RFC 8936 Section 2.3: each member name of `sets` is the `jti` of that SET.
    let mislabeled = json!({"sets": {"wrong-name": signed("real-jti")}}).to_string();
    let correct = json!({"sets": {"real-jti": signed("real-jti")}}).to_string();
    let empty = json!({"sets": {}}).to_string();
    let (base, mut rx) = peer(vec![
        Reply::Fixed(200, mislabeled),
        Reply::Fixed(200, correct),
        Reply::Fixed(200, empty),
    ])
    .await;
    let verifier = SetVerifier::new(ISS)
        .with_audience([AUD])
        .with_hs256(b"0123456789abcdef0123456789abcdef")
        .unwrap();
    let mut poller = PollingReceiver::new(PollClient::new(base, None), SetReceiver::new(verifier));

    let first = poller.poll(None, true).await.unwrap();
    assert!(first.sets.is_empty());
    assert_eq!(first.rejected["wrong-name"].err.as_str(), "invalid_request");
    rx.recv().await.unwrap();

    // The rejection is reported, and the correctly labelled redelivery is accepted
    // (the mislabeled copy did not poison the duplicate cache).
    let second = poller.poll(None, true).await.unwrap();
    let req: serde_json::Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
    assert_eq!(req["setErrs"]["wrong-name"]["err"], "invalid_request");
    assert!(req.get("ack").is_none());
    assert_eq!(second.sets.len(), 1);
    assert_eq!(second.sets[0].claims.jti.as_deref(), Some("real-jti"));

    poller.poll(None, true).await.unwrap();
    let req: serde_json::Value = serde_json::from_str(&rx.recv().await.unwrap()).unwrap();
    assert_eq!(req["ack"], json!(["real-jti"]));
}
