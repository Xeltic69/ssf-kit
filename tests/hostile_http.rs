//! Robustness of the HTTP endpoints against hostile receivers and transmitters:
//! random methods, query strings, headers and bodies (raw bytes and spec-shaped JSON)
//! sent to the axum transmitter and receiver routers must never produce a 5xx answer
//! or take the server down.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use proptest::prelude::*;
use serde_json::{Value, json};
use ssf_kit::config::DefaultSubjects;
use ssf_kit::delivery::SetReceiver;
use ssf_kit::transmitter::{MemoryStore, ReceiverContext, StaticBearerAuth, Transmitter, TransmitterOptions};
use ssf_kit::{Algorithm, Audience, SecEvent, SetBuilder, SetSigner, SetVerifier, SubjectId};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

const KEY: &[u8] = include_bytes!("keys/es256-private.pem");

struct Env {
    rt: Runtime,
    client: reqwest::Client,
    tx: String,
    rx: String,
    valid_set: String,
}

fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (tx, rx, valid_set) = rt.block_on(async {
            // Transmitter with the default (strict) endpoint policy: hostile push URLs
            // pointing at private addresses must be rejected, not fetched.
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tx = format!("http://{}", l.local_addr().unwrap());
            let mut opts = TransmitterOptions::new(&tx);
            opts.default_subjects = DefaultSubjects::None;
            opts.long_poll_timeout = Duration::from_millis(100);
            let signer = SetSigner::from_pem(Algorithm::ES256, KEY, Some("k1".into())).unwrap();
            let engine = Arc::new(Transmitter::new(opts, MemoryStore::new(), signer.clone()));
            let auth = StaticBearerAuth::new().with_token(
                "rtoken",
                ReceiverContext {
                    receiver_id: "rp1".into(),
                    audience: Audience::One("https://rp.example.com".into()),
                },
            );
            let app = ssf_kit::axum::transmitter_router(engine, Arc::new(auth));
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

            // Receiver push endpoint.
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let rx = format!("http://{}/events", l.local_addr().unwrap());
            let verifier = SetVerifier::new(tx.clone())
                .with_audience(["https://rp.example.com"])
                .with_jwks(&signer.jwks().unwrap())
                .unwrap();
            let app = ssf_kit::axum::receiver_router(
                "/events",
                Arc::new(SetReceiver::new(verifier)),
                Some("Bearer push".into()),
            );
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

            let valid_set = signer
                .sign(
                    &SetBuilder::new(tx.clone())
                        .audience("https://rp.example.com")
                        .subject(SubjectId::email("a@example.com"))
                        .event(&SecEvent::session_revoked(Some(1)))
                        .build(),
                )
                .unwrap();
            (tx, rx, valid_set)
        });
        Env {
            rt,
            client: reqwest::Client::new(),
            tx,
            rx,
            valid_set,
        }
    })
}

const SPEC_KEYS: &[&str] = &[
    "stream_id",
    "delivery",
    "method",
    "endpoint_url",
    "authorization_header",
    "events_requested",
    "events_delivered",
    "description",
    "status",
    "reason",
    "subject",
    "format",
    "email",
    "id",
    "iss",
    "sub",
    "user",
    "verified",
    "state",
    "maxEvents",
    "returnImmediately",
    "ack",
    "setErrs",
    "err",
    "inactivity_timeout",
    "aud",
];

/// JSON values whose object keys are the members the SSF, RFC 8935/8936 and RFC 9493
/// models read, so deserialisation goes deep before it fails.
fn spec_json() -> impl Strategy<Value = Value> {
    let key = prop::sample::select(SPEC_KEYS.to_vec());
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>().prop_map(Value::from),
        prop::sample::select(vec![
            "enabled",
            "paused",
            "disabled",
            "email",
            "opaque",
            "iss_sub",
            "urn:ietf:rfc:8935",
            "urn:ietf:rfc:8936",
            "http://127.0.0.1:1/x",
            "https://169.254.169.254/latest",
            "https://[::1]/x",
            "https://receiver.example.com/events",
            "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
        ])
        .prop_map(Value::from),
        "\\PC{0,16}".prop_map(Value::from),
    ];
    leaf.prop_recursive(4, 64, 8, move |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(key.clone(), inner, 0..8)
                .prop_map(|m| Value::Object(m.into_iter().map(|(k, v)| (k.to_string(), v)).collect())),
        ]
    })
}

#[derive(Debug, Clone)]
enum Body {
    Empty,
    Bytes(Vec<u8>),
    Json(Value),
}

fn body() -> impl Strategy<Value = Body> {
    prop_oneof![
        1 => Just(Body::Empty),
        2 => prop::collection::vec(any::<u8>(), 0..256).prop_map(Body::Bytes),
        6 => spec_json().prop_map(Body::Json),
    ]
}

const SESSION_REVOKED: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";

/// The transmitter's receiver-facing endpoints (SSF 1.0 Section 8, RFC 8936).
#[derive(Debug, Clone, Copy, PartialEq)]
enum Endpoint {
    Create,
    Read,
    Update,
    Replace,
    Delete,
    StatusGet,
    StatusSet,
    AddSubject,
    RemoveSubject,
    Verify,
    Poll,
}

const ENDPOINTS: [Endpoint; 11] = [
    Endpoint::Create,
    Endpoint::Read,
    Endpoint::Update,
    Endpoint::Replace,
    Endpoint::Delete,
    Endpoint::StatusGet,
    Endpoint::StatusSet,
    Endpoint::AddSubject,
    Endpoint::RemoveSubject,
    Endpoint::Verify,
    Endpoint::Poll,
];

/// Method, path, whether the stream id goes into the query, and a valid request body.
fn template(ep: Endpoint, id: &str) -> (reqwest::Method, String, bool, Option<Value>) {
    use reqwest::Method as M;
    let subject = json!({"format": "email", "email": "a@example.com"});
    match ep {
        Endpoint::Create => (
            M::POST,
            "/ssf/stream".into(),
            false,
            Some(json!({"delivery": {"method": "urn:ietf:rfc:8936"},
                        "events_requested": [SESSION_REVOKED], "description": "d"})),
        ),
        Endpoint::Read => (M::GET, "/ssf/stream".into(), true, None),
        Endpoint::Update => (
            M::PATCH,
            "/ssf/stream".into(),
            false,
            Some(json!({"stream_id": id, "description": "x", "events_requested": [SESSION_REVOKED]})),
        ),
        Endpoint::Replace => (
            M::PUT,
            "/ssf/stream".into(),
            false,
            Some(
                json!({"stream_id": id, "delivery": {"method": "urn:ietf:rfc:8936"},
                        "events_requested": [SESSION_REVOKED]}),
            ),
        ),
        Endpoint::Delete => (M::DELETE, "/ssf/stream".into(), true, None),
        Endpoint::StatusGet => (M::GET, "/ssf/status".into(), true, None),
        Endpoint::StatusSet => (
            M::POST,
            "/ssf/status".into(),
            false,
            Some(json!({"stream_id": id, "status": "paused", "reason": "r"})),
        ),
        Endpoint::AddSubject => (
            M::POST,
            "/ssf/subjects:add".into(),
            false,
            Some(json!({"stream_id": id, "subject": subject, "verified": true})),
        ),
        Endpoint::RemoveSubject => (
            M::POST,
            "/ssf/subjects:remove".into(),
            false,
            Some(json!({"stream_id": id, "subject": subject})),
        ),
        Endpoint::Verify => (
            M::POST,
            "/ssf/verify".into(),
            false,
            Some(json!({"stream_id": id, "state": "s"})),
        ),
        Endpoint::Poll => (
            M::POST,
            format!("/ssf/poll/{id}"),
            false,
            Some(json!({"maxEvents": 10, "returnImmediately": true, "ack": ["x"],
                        "setErrs": {"y": {"err": "invalid_request", "description": "d"}}})),
        ),
    }
}

/// One change to a valid request: set `key` to `value` at the top level (0) or inside
/// the `delivery` (1) or `subject` (2) object.
type Mutation = (u8, String, Value);

fn mutation() -> impl Strategy<Value = Mutation> {
    (0u8..3, spec_key(), spec_json())
}

fn spec_key() -> impl Strategy<Value = String> {
    prop_oneof![
        8 => prop::sample::select(SPEC_KEYS.to_vec()).prop_map(String::from),
        1 => "\\PC{0,8}",
    ]
}

fn apply(body: &mut Value, (target, key, value): Mutation) {
    let Some(obj) = body.as_object_mut() else { return };
    let slot = match target {
        0 => obj,
        _ => {
            let name = if target == 1 { "delivery" } else { "subject" };
            match obj.entry(name).or_insert_with(|| json!({})).as_object_mut() {
                Some(o) => o,
                None => return,
            }
        }
    };
    slot.insert(key, value);
}

/// How the request deviates from the endpoint's valid template.
#[derive(Debug, Clone)]
enum Shape {
    /// The valid template with field mutations.
    Mutated(Vec<Mutation>),
    /// A completely different body.
    Replaced(Body),
}

fn shape() -> impl Strategy<Value = Shape> {
    prop_oneof![
        4 => prop::collection::vec(mutation(), 0..4).prop_map(Shape::Mutated),
        1 => body().prop_map(Shape::Replaced),
    ]
}

/// `None`: the stream id of a fresh stream; `Some(s)`: arbitrary text instead.
fn id_override() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        5 => Just(None),
        1 => "\\PC{0,40}".prop_map(Some),
    ]
}

fn create_stream(e: &Env) -> String {
    e.rt.block_on(async {
        let v: Value = e
            .client
            .post(format!("{}/ssf/stream", e.tx))
            .bearer_auth("rtoken")
            .json(&json!({"delivery": {"method": "urn:ietf:rfc:8936"}}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        v["stream_id"].as_str().unwrap().to_string()
    })
}

fn auth() -> impl Strategy<Value = Option<&'static str>> {
    prop::sample::select(vec![
        Some("Bearer rtoken"),
        Some("Bearer rtoken"),
        Some("Bearer rtoken"),
        Some("Bearer wrong"),
        Some("Basic cnRva2Vu"),
        None,
    ])
}

fn send(
    e: &Env,
    method: reqwest::Method,
    url: String,
    query: Option<Vec<(&str, String)>>,
    auth: Option<&str>,
    content_type: Option<&str>,
    body: Body,
) -> reqwest::StatusCode {
    e.rt.block_on(async {
        let mut r = e.client.request(method, url).timeout(Duration::from_secs(10));
        if let Some(q) = query {
            r = r.query(&q);
        }
        if let Some(a) = auth {
            r = r.header("Authorization", a);
        }
        if let Some(ct) = content_type {
            r = r.header("Content-Type", ct);
        }
        r = match body {
            Body::Empty => r,
            Body::Bytes(b) => r.body(b),
            Body::Json(v) => r.body(serde_json::to_vec(&v).unwrap()),
        };
        r.send().await.expect("server answers").status()
    })
}

fn server_alive(e: &Env) -> bool {
    let url = format!("{}/.well-known/ssf-configuration", e.tx);
    e.rt.block_on(async { e.client.get(url).send().await.map(|r| r.status().is_success()) })
        .unwrap_or(false)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 400, ..ProptestConfig::default() })]

    #[test]
    fn transmitter_endpoints_never_answer_5xx(
        ep in prop::sample::select(ENDPOINTS.to_vec()),
        sh in shape(),
        id in id_override(),
        a in auth(),
    ) {
        let e = env();
        let id = id.unwrap_or_else(|| create_stream(e));
        let (m, p, in_query, tpl) = template(ep, &id);
        let body = match (sh.clone(), tpl) {
            (Shape::Replaced(b), _) => b,
            (Shape::Mutated(_), None) => Body::Empty,
            (Shape::Mutated(ms), Some(mut v)) => {
                for x in ms {
                    apply(&mut v, x);
                }
                Body::Json(v)
            }
        };
        let q = in_query.then(|| vec![("stream_id", id.clone())]);
        let status = send(e, m.clone(), format!("{}{p}", e.tx), q, a, Some("application/json"), body);
        prop_assert!(status.as_u16() < 500, "{ep:?} {sh:?} -> {status}");
        prop_assert!(server_alive(e));
    }

    #[test]
    fn unknown_routes_and_methods_never_answer_5xx(
        m in prop::sample::select(vec![
            reqwest::Method::GET,
            reqwest::Method::POST,
            reqwest::Method::PUT,
            reqwest::Method::PATCH,
            reqwest::Method::DELETE,
        ]),
        p in prop_oneof![
            prop::sample::select(vec!["/ssf/stream", "/ssf/status", "/ssf/verify", "/jwks.json",
                                      "/.well-known/ssf-configuration", "/ssf/poll"]).prop_map(String::from),
            "/ssf/poll/[^/?#]{0,40}",
            "/[^?#]{0,40}",
        ],
        b in body(),
    ) {
        let e = env();
        let status = send(e, m.clone(), format!("{}{p}", e.tx), None, Some("Bearer rtoken"), None, b);
        prop_assert!(status.as_u16() < 500, "{m} {p} -> {status}");
    }

    #[test]
    fn push_endpoint_never_answers_5xx(
        ct in prop::sample::select(vec![
            Some("application/secevent+jwt"),
            Some("Application/SecEvent+JWT; charset=utf-8"),
            Some("application/json"),
            Some(";;;"),
            None,
        ]),
        a in prop::sample::select(vec![Some("Bearer push"), Some("Bearer nope"), None]),
        b in prop_oneof![
            prop::collection::vec(any::<u8>(), 0..512),
            "[A-Za-z0-9_.=-]{0,300}".prop_map(String::into_bytes),
            (0usize..400, any::<u8>()).prop_map(|(i, c)| {
                // A valid SET with one byte replaced.
                let mut t = env().valid_set.clone().into_bytes();
                let i = i % t.len();
                t[i] = c;
                t
            }),
        ],
    ) {
        let e = env();
        let status = send(e, reqwest::Method::POST, e.rx.clone(), None, a, ct, Body::Bytes(b));
        // RFC 8935 2.2/2.3: 202 for an accepted SET, 400 for any rejected one.
        prop_assert!(status.as_u16() == 202 || status.as_u16() == 400, "{status}");
    }
}

#[test]
fn push_endpoint_accepts_the_valid_set() {
    // Guard against the property above passing only because everything is rejected.
    let e = env();
    let status = send(
        e,
        reqwest::Method::POST,
        e.rx.clone(),
        None,
        Some("Bearer push"),
        Some("application/secevent+jwt"),
        Body::Bytes(e.valid_set.clone().into_bytes()),
    );
    assert_eq!(status.as_u16(), 202);
}

#[test]
fn every_template_is_accepted() {
    // Guard: the mutation-free templates must succeed, so the property above explores
    // the deep (post-parse) code paths and not only early rejections.
    let e = env();
    for ep in ENDPOINTS {
        let id = create_stream(e);
        let (m, p, in_query, tpl) = template(ep, &id);
        let body = tpl.map_or(Body::Empty, Body::Json);
        let q = in_query.then(|| vec![("stream_id", id.clone())]);
        let status = send(
            e,
            m,
            format!("{}{p}", e.tx),
            q,
            Some("Bearer rtoken"),
            Some("application/json"),
            body,
        );
        assert!(status.is_success(), "{ep:?} -> {status}");
    }
}
