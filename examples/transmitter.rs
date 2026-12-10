//! Example SSF transmitter on http://127.0.0.1:8080 (development only: plain HTTP).
//!
//! Run: `cargo run --example transmitter --features axum`
//! Receivers authenticate with `Authorization: Bearer receiver-token`.
//! Trigger a CAEP session-revoked event for a subject:
//! `curl -X POST "http://127.0.0.1:8080/admin/revoke?email=alice@example.com"`

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::routing::post;
use ssf_kit::Algorithm;
use ssf_kit::config::DefaultSubjects;
use ssf_kit::delivery::EndpointPolicy;
use ssf_kit::delivery::push::PushClient;
use ssf_kit::transmitter::{MemoryStore, ReceiverContext, StaticBearerAuth, Transmitter, TransmitterOptions};
use ssf_kit::{Audience, SecEvent, SetSigner, SubjectId};

const KEY: &[u8] = include_bytes!("../tests/keys/es256-private.pem");

#[tokio::main]
async fn main() {
    let addr = std::env::var("SSF_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let issuer = format!("http://{addr}");
    let mut opts = TransmitterOptions::new(&issuer);
    // Local development only: allow http:// and loopback push endpoints.
    opts.endpoint_policy = EndpointPolicy::allow_local_development();
    opts.default_subjects = DefaultSubjects::None;
    // Pause streams after one hour without receiver activity (SSF 1.0 8.1.1).
    opts.inactivity_timeout = Some(3600);
    let signer = SetSigner::from_pem(Algorithm::ES256, KEY, Some("example-key".into())).expect("key");
    let engine = Arc::new(
        Transmitter::new(opts, MemoryStore::new(), signer).with_pusher(Arc::new(PushClient::with_policy(
            EndpointPolicy::allow_local_development(),
        ))),
    );
    let auth = StaticBearerAuth::new().with_token(
        "receiver-token",
        ReceiverContext {
            receiver_id: "example-receiver".into(),
            audience: Audience::One("https://receiver.example.com".into()),
        },
    );
    // Housekeeping: enforce inactivity_timeout and retry SETs whose push failed.
    let housekeeping = engine.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            if let Ok(r) = housekeeping.expire_inactive().await {
                for id in r.paused {
                    println!("paused inactive stream {id}");
                }
            }
            let _ = housekeeping.retry_retained().await;
        }
    });
    let admin = axum::Router::new()
        .route("/admin/revoke", post(revoke))
        .with_state(engine.clone());
    let app = ssf_kit::axum::transmitter_router(engine, Arc::new(auth)).merge(admin);
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind");
    println!("transmitter {issuer} (config: {issuer}/.well-known/ssf-configuration)");
    axum::serve(listener, app).await.expect("serve");
}

async fn revoke(
    State(engine): State<Arc<Transmitter<MemoryStore>>>,
    Query(q): Query<HashMap<String, String>>,
) -> String {
    let Some(email) = q.get("email") else {
        return "missing ?email=".into();
    };
    let event = SecEvent::session_revoked(Some(ssf_kit::set::now()));
    match engine
        .publish(&event, &SubjectId::email(email.clone()), Some(uuid_txn()))
        .await
    {
        Ok(r) => format!(
            "pushed {} queued {} held {} failed {}\n",
            r.pushed.len(),
            r.queued.len(),
            r.held.len(),
            r.failed.len()
        ),
        Err(e) => format!("error: {e}\n"),
    }
}

fn uuid_txn() -> String {
    format!("txn-{}", ssf_kit::set::now())
}
