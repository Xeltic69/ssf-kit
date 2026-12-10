//! End-to-end: a transmitter (axum) and a receiver run on localhost; a CAEP
//! session-revoked event is delivered via push (RFC 8935) and via poll (RFC 8936).

use std::sync::Arc;
use std::time::Duration;

use ssf_kit::client::{ClientError, TransmitterClient};
use ssf_kit::config::{DefaultSubjects, ValidationOptions};
use ssf_kit::delivery::EndpointPolicy;
use ssf_kit::delivery::SetReceiver;
use ssf_kit::delivery::poll::{PollClient, PollingReceiver};
use ssf_kit::delivery::push::PushClient;
use ssf_kit::event::{StreamState, uri};
use ssf_kit::stream::{AddSubjectRequest, Delivery, StreamConfigRequest, StreamStatus, VerificationRequest};
use ssf_kit::transmitter::{MemoryStore, ReceiverContext, StaticBearerAuth, Transmitter, TransmitterOptions};
use ssf_kit::{
    Algorithm, Audience, ComplexSubject, SecEvent, SetSigner, SetVerifier, SubjectId, VerifiedSet,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc::UnboundedReceiver;

const KEY: &[u8] = include_bytes!("keys/es256-private.pem");
const AUD: &str = "https://receiver.example.com";

struct Env {
    issuer: String,
    engine: Arc<Transmitter<MemoryStore>>,
}

async fn start_transmitter() -> Env {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let mut opts = TransmitterOptions::new(&issuer);
    // Local development only: allow http:// and loopback push endpoints.
    opts.endpoint_policy = EndpointPolicy::allow_local_development();
    opts.default_subjects = DefaultSubjects::None;
    opts.long_poll_timeout = Duration::from_secs(2);
    let signer = SetSigner::from_pem(Algorithm::ES256, KEY, Some("k1".into())).unwrap();
    let engine = Arc::new(
        Transmitter::new(opts, MemoryStore::new(), signer).with_pusher(Arc::new(PushClient::with_policy(
            EndpointPolicy::allow_local_development(),
        ))),
    );
    let auth = StaticBearerAuth::new().with_token(
        "rtoken",
        ReceiverContext {
            receiver_id: "rp1".into(),
            audience: Audience::One(AUD.into()),
        },
    );
    let app = ssf_kit::axum::transmitter_router(engine.clone(), Arc::new(auth));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env { issuer, engine }
}

async fn receiver_parts(env: &Env) -> (TransmitterClient, SetReceiver, UnboundedReceiver<VerifiedSet>) {
    let opts = ValidationOptions {
        allow_insecure_localhost: true,
    };
    let client = TransmitterClient::discover(&env.issuer, Some("Bearer rtoken".into()), &opts)
        .await
        .unwrap();
    let jwks = client.jwks().await.unwrap();
    let verifier = SetVerifier::new(&env.issuer)
        .with_audience([AUD])
        .with_jwks(&jwks)
        .unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    (client, SetReceiver::new(verifier).with_sink(tx), rx)
}

async fn next(rx: &mut UnboundedReceiver<VerifiedSet>) -> VerifiedSet {
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("timed out")
        .expect("channel closed")
}

fn alice() -> SubjectId {
    SubjectId::email("alice@example.com")
}

#[tokio::test(flavor = "multi_thread")]
async fn session_revoked_via_push() {
    let env = start_transmitter().await;
    let (client, receiver, mut rx) = receiver_parts(&env).await;
    let receiver = Arc::new(receiver);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let push_url = format!("http://{}/events", listener.local_addr().unwrap());
    let app = ssf_kit::axum::receiver_router("/events", receiver.clone(), Some("Bearer push-secret".into()));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let stream = client
        .create_stream(&StreamConfigRequest {
            delivery: Some(Delivery::push(&push_url, Some("Bearer push-secret".into()))),
            events_requested: Some(vec![
                uri::SESSION_REVOKED.into(),
                "urn:example:unsupported".into(),
            ]),
            description: Some("e2e push".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(stream.events_delivered, vec![uri::SESSION_REVOKED.to_string()]);
    assert_eq!(client.list_streams().await.unwrap().len(), 1);

    // Verification round trip with state.
    receiver.expect_verification_state("st-1");
    client
        .request_verification(&VerificationRequest {
            stream_id: stream.stream_id.clone(),
            state: Some("st-1".into()),
        })
        .await
        .unwrap();
    let v = next(&mut rx).await;
    assert!(matches!(v.claims.event().unwrap(), SecEvent::Verification(_)));
    assert_eq!(v.claims.sub_id, Some(SubjectId::opaque(stream.stream_id.clone())));

    client
        .add_subject(&AddSubjectRequest {
            stream_id: stream.stream_id.clone(),
            subject: alice(),
            verified: Some(true),
        })
        .await
        .unwrap();
    // Event with a complex subject whose user is alice.
    let subject: SubjectId = ComplexSubject::new()
        .with("user", alice())
        .with("session", SubjectId::opaque("sess-42"))
        .into();
    let report = env
        .engine
        .publish(
            &SecEvent::session_revoked(Some(1_700_000_000)),
            &subject,
            Some("txn-e2e".into()),
        )
        .await
        .unwrap();
    assert_eq!(report.pushed.len(), 1, "{report:?}");
    let set = next(&mut rx).await;
    assert_eq!(set.header.typ.as_deref(), Some("secevent+jwt"));
    assert_eq!(set.header.kid.as_deref(), Some("k1"));
    assert_eq!(set.claims.txn.as_deref(), Some("txn-e2e"));
    assert_eq!(set.claims.sub_id, Some(subject.clone()));
    match set.claims.event().unwrap() {
        SecEvent::SessionRevoked(e) => assert_eq!(e.common.event_timestamp, Some(1_700_000_000)),
        other => panic!("unexpected {other:?}"),
    }

    // Pause on request: events are held, then delivered on enable.
    let paused = StreamStatus {
        stream_id: stream.stream_id.clone(),
        status: StreamState::Paused,
        reason: None,
    };
    client.update_status(&paused).await.unwrap();
    assert_eq!(
        client.get_status(&stream.stream_id).await.unwrap().status,
        StreamState::Paused
    );
    let r = env
        .engine
        .publish(&SecEvent::session_revoked(None), &alice(), None)
        .await
        .unwrap();
    assert_eq!(r.held.len(), 1);
    client
        .update_status(&StreamStatus {
            status: StreamState::Enabled,
            ..paused
        })
        .await
        .unwrap();
    assert!(matches!(
        next(&mut rx).await.claims.event().unwrap(),
        SecEvent::SessionRevoked(_)
    ));

    // Wrong receiver credentials and unknown stream.
    let bad =
        TransmitterClient::from_configuration(client.configuration().clone(), Some("Bearer nope".into()));
    assert!(matches!(
        bad.list_streams().await,
        Err(ClientError::Status { status: 401, .. })
    ));
    assert!(matches!(
        client.get_stream("missing").await,
        Err(ClientError::Status { status: 404, .. })
    ));

    client.delete_stream(&stream.stream_id).await.unwrap();
    assert!(client.list_streams().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn session_revoked_via_poll() {
    let env = start_transmitter().await;
    let (client, receiver, _rx) = receiver_parts(&env).await;
    // No delivery member: SSF 8.1.1.1 says the transmitter assumes poll.
    let stream = client
        .create_stream(&StreamConfigRequest {
            events_requested: Some(vec![uri::SESSION_REVOKED.into()]),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(stream.delivery.is_poll());
    let endpoint = stream.delivery.endpoint_url.clone().unwrap();
    client
        .add_subject(&AddSubjectRequest {
            stream_id: stream.stream_id.clone(),
            subject: alice(),
            verified: None,
        })
        .await
        .unwrap();
    let mut poller = PollingReceiver::new(
        PollClient::new(endpoint.clone(), Some("Bearer rtoken".into())),
        receiver,
    );

    // Nothing queued yet: returnImmediately gives an empty response.
    assert!(poller.poll(None, true).await.unwrap().sets.is_empty());

    // Long poll: publish while the request is waiting.
    let engine = env.engine.clone();
    let publisher = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        engine
            .publish(
                &SecEvent::session_revoked(Some(5)),
                &alice(),
                Some("txn-poll".into()),
            )
            .await
            .unwrap()
    });
    let batch = poller.poll(Some(10), false).await.unwrap();
    assert_eq!(publisher.await.unwrap().queued.len(), 1);
    assert_eq!(batch.sets.len(), 1);
    let set = &batch.sets[0];
    assert!(matches!(set.claims.event().unwrap(), SecEvent::SessionRevoked(_)));
    assert_eq!(set.claims.txn.as_deref(), Some("txn-poll"));

    // Acknowledge-only request, then the queue is empty.
    poller.flush_acks().await.unwrap();
    assert!(poller.poll(None, true).await.unwrap().sets.is_empty());

    // A SET the receiver cannot verify is reported back via setErrs.
    let foreign = SetSigner::from_pem(
        Algorithm::ES256,
        include_bytes!("keys/other-es256-private.pem"),
        Some("k1".into()),
    )
    .unwrap();
    let claims = ssf_kit::SetBuilder::new(env.issuer.clone())
        .audience(AUD)
        .subject(alice())
        .event(&SecEvent::session_revoked(None))
        .build();
    let jti = claims.jti.clone().unwrap();
    env.engine
        .store()
        .enqueue(
            &stream.stream_id,
            ssf_kit::transmitter::QueuedSet {
                jti: jti.clone(),
                token: foreign.sign(&claims).unwrap(),
                delivered_at: None,
            },
        )
        .await
        .unwrap();
    use ssf_kit::transmitter::StreamStore;
    let batch = poller.poll(None, true).await.unwrap();
    assert!(batch.sets.is_empty());
    assert_eq!(batch.rejected[&jti].err.as_str(), "invalid_key");
    poller.flush_acks().await.unwrap();
    let errors = env.engine.delivery_errors(&stream.stream_id);
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].0, jti);

    // Raw poll without credentials is rejected.
    let anon = PollClient::new(endpoint, None);
    assert!(anon.poll(&Default::default()).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn push_receiver_auth_failure_is_rfc8935_error() {
    // Regression: a wrong/missing Authorization header returned a bare 401.
    let env = start_transmitter().await;
    let (_client, receiver, _rx) = receiver_parts(&env).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/events", listener.local_addr().unwrap());
    let app =
        ssf_kit::axum::receiver_router("/events", Arc::new(receiver), Some("Bearer push-secret".into()));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let push = PushClient::with_policy(EndpointPolicy::allow_local_development());
    for auth in [None, Some("Bearer wrong")] {
        match push.push(&url, auth, "x.y.z").await {
            Err(ssf_kit::delivery::PushError::Rejected(e)) => {
                assert_eq!(e.err.as_str(), "authentication_failed");
                assert!(!e.description.is_empty());
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn push_does_not_follow_redirects() {
    // Regression (SSRF): a receiver endpoint answering 307 must not make the
    // transmitter forward the SET to the redirect target.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_url = format!("http://{}/internal", target.local_addr().unwrap());
    let target_app = axum::Router::new().route(
        "/internal",
        axum::routing::post(move || {
            h.fetch_add(1, Ordering::SeqCst);
            async { axum::http::StatusCode::ACCEPTED }
        }),
    );
    tokio::spawn(async move { axum::serve(target, target_app).await.unwrap() });
    let redirector = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_url = format!("http://{}/events", redirector.local_addr().unwrap());
    let to = target_url.clone();
    let redirect_app = axum::Router::new().route(
        "/events",
        axum::routing::post(move || {
            let to = to.clone();
            async move { axum::response::Redirect::temporary(&to) }
        }),
    );
    tokio::spawn(async move { axum::serve(redirector, redirect_app).await.unwrap() });
    let push = PushClient::with_policy(EndpointPolicy::allow_local_development());
    let r = push.push(&redirect_url, None, "x.y.z").await;
    assert!(matches!(r, Err(ssf_kit::delivery::PushError::Http(307))), "{r:?}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "redirect target must not be contacted"
    );
}
