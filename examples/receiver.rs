//! Example SSF receiver for the example transmitter (development only: plain HTTP).
//!
//! Run the transmitter first, then:
//! `cargo run --example receiver --features axum -- push alice@example.com`
//! or `cargo run --example receiver --features axum -- poll alice@example.com`

use std::sync::Arc;
use std::time::Duration;

use ssf_kit::client::TransmitterClient;
use ssf_kit::config::ValidationOptions;
use ssf_kit::delivery::SetReceiver;
use ssf_kit::delivery::poll::{PollClient, PollingReceiver};
use ssf_kit::event::uri;
use ssf_kit::stream::{AddSubjectRequest, Delivery, StreamConfigRequest, VerificationRequest};
use ssf_kit::{SetVerifier, SubjectId};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_else(|| "push".into());
    let email = args.next().unwrap_or_else(|| "alice@example.com".into());
    let issuer = std::env::var("SSF_ISSUER").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let listen = std::env::var("SSF_RECEIVER_ADDR").unwrap_or_else(|_| "127.0.0.1:8081".into());

    let opts = ValidationOptions {
        allow_insecure_localhost: true,
    };
    let client = TransmitterClient::discover(&issuer, Some("Bearer receiver-token".into()), &opts).await?;
    let verifier = SetVerifier::new(&issuer)
        .with_audience(["https://receiver.example.com"])
        .with_jwks(&client.jwks().await?)?;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let receiver = SetReceiver::new(verifier).with_sink(tx);
    let events = Some(vec![
        uri::SESSION_REVOKED.to_string(),
        uri::CREDENTIAL_CHANGE.to_string(),
    ]);

    if mode == "push" {
        let receiver = Arc::new(receiver);
        let secret = "Bearer push-secret".to_string();
        let app = ssf_kit::axum::receiver_router("/events", receiver.clone(), Some(secret.clone()));
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        tokio::spawn(async move { axum::serve(listener, app).await });
        let stream = client
            .create_stream(&StreamConfigRequest {
                delivery: Some(Delivery::push(format!("http://{listen}/events"), Some(secret))),
                events_requested: events,
                description: Some("ssf-kit example receiver (push)".into()),
                ..Default::default()
            })
            .await?;
        println!("created push stream {}", stream.stream_id);
        client
            .add_subject(&AddSubjectRequest {
                stream_id: stream.stream_id.clone(),
                subject: SubjectId::email(&email),
                verified: Some(true),
            })
            .await?;
        receiver.expect_verification_state("hello");
        client
            .request_verification(&VerificationRequest {
                stream_id: stream.stream_id,
                state: Some("hello".into()),
            })
            .await?;
        println!("waiting for events (trigger: curl -X POST \"{issuer}/admin/revoke?email={email}\")");
        while let Some(set) = rx.recv().await {
            println!(
                "received {} jti={}",
                set.claims.events.keys().next().unwrap(),
                set.jti()
            );
        }
    } else {
        let stream = client
            .create_stream(&StreamConfigRequest {
                events_requested: events,
                ..Default::default()
            })
            .await?;
        let endpoint = stream.delivery.endpoint_url.clone().ok_or("no poll endpoint")?;
        println!("created poll stream {} at {endpoint}", stream.stream_id);
        client
            .add_subject(&AddSubjectRequest {
                stream_id: stream.stream_id.clone(),
                subject: SubjectId::email(&email),
                verified: None,
            })
            .await?;
        let mut poller = PollingReceiver::new(
            PollClient::new(endpoint, Some("Bearer receiver-token".into())),
            receiver,
        );
        loop {
            let batch = poller.poll(Some(10), false).await?;
            for set in batch.sets {
                println!(
                    "received {} jti={}",
                    set.claims.events.keys().next().unwrap(),
                    set.jti()
                );
            }
            while let Ok(set) = rx.try_recv() {
                let _ = set; // sink copies are also delivered; ignore here
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    Ok(())
}
