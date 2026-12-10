use super::*;
use crate::delivery::SetErrorCode;
use crate::event::uri;
use crate::set::SetVerifier;
use std::sync::Mutex as StdMutex;

#[derive(Default)]
struct RecordingPusher {
    sent: StdMutex<Vec<(String, String)>>,
    reject: bool,
}

impl SetPusher for RecordingPusher {
    fn push<'a>(
        &'a self,
        endpoint: &'a str,
        _a: Option<&'a str>,
        set: &'a str,
    ) -> BoxFuture<'a, Result<(), PushError>> {
        Box::pin(async move {
            if self.reject {
                return Err(PushError::Rejected(SetErrorResponse::new(
                    SetErrorCode::InvalidKey,
                    "nope",
                )));
            }
            self.sent
                .lock()
                .unwrap()
                .push((endpoint.to_string(), set.to_string()));
            Ok(())
        })
    }
}

const ISS: &str = "https://tr.example.com";

fn ctx(id: &str) -> ReceiverContext {
    ReceiverContext {
        receiver_id: id.into(),
        audience: Audience::One(format!("https://{id}.example.com")),
    }
}

fn engine(pusher: Arc<RecordingPusher>, opts: TransmitterOptions) -> Transmitter<MemoryStore> {
    Transmitter::new(opts, MemoryStore::new(), SetSigner::hs256(b"k", None).unwrap()).with_pusher(pusher)
}

fn push_req(events: &[&str]) -> StreamConfigRequest {
    StreamConfigRequest {
        delivery: Some(Delivery::push(
            "https://rp.example.com/events",
            Some("Bearer x".into()),
        )),
        events_requested: Some(events.iter().map(|s| s.to_string()).collect()),
        ..Default::default()
    }
}

#[tokio::test]
async fn create_defaults_to_poll_and_intersects_events() {
    let t = engine(Arc::default(), TransmitterOptions::new(ISS));
    let c = t
        .create_stream(
            &ctx("a"),
            StreamConfigRequest {
                events_requested: Some(vec![uri::SESSION_REVOKED.into(), "urn:unknown".into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(c.delivery.is_poll());
    assert!(c.delivery.endpoint_url.unwrap().ends_with(&c.stream_id));
    assert_eq!(c.events_delivered, vec![uri::SESSION_REVOKED.to_string()]);
    assert_eq!(c.iss, ISS);
    // other receivers cannot see it
    assert_eq!(
        t.get_stream(&ctx("b"), &c.stream_id).await.unwrap_err().status,
        404
    );
    assert_eq!(t.list_streams(&ctx("a")).await.unwrap().len(), 1);
}

#[tokio::test]
async fn single_stream_policy_returns_409() {
    let mut o = TransmitterOptions::new(ISS);
    o.allow_multiple_streams = false;
    let t = engine(Arc::default(), o);
    t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    assert_eq!(
        t.create_stream(&ctx("a"), push_req(&[]))
            .await
            .unwrap_err()
            .status,
        409
    );
}

#[tokio::test]
async fn patch_put_semantics() {
    let t = engine(Arc::default(), TransmitterOptions::new(ISS));
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let patched = t
        .update_stream(
            &ctx("a"),
            StreamConfigRequest {
                stream_id: Some(c.stream_id.clone()),
                description: Some("d".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(patched.events_delivered, c.events_delivered);
    assert_eq!(patched.description.as_deref(), Some("d"));
    // transmitter-supplied mismatch -> 400
    let bad = t
        .update_stream(
            &ctx("a"),
            StreamConfigRequest {
                stream_id: Some(c.stream_id.clone()),
                iss: Some("https://other".into()),
                ..Default::default()
            },
        )
        .await;
    assert_eq!(bad.unwrap_err().status, 400);
    // PUT without events_requested / delivery / description removes them
    let put = t
        .replace_stream(
            &ctx("a"),
            StreamConfigRequest {
                stream_id: Some(c.stream_id.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(put.events_delivered.is_empty() && put.description.is_none() && put.delivery.is_poll());
    t.delete_stream(&ctx("a"), &c.stream_id).await.unwrap();
    assert_eq!(
        t.get_status(&ctx("a"), &c.stream_id).await.unwrap_err().status,
        404
    );
}

#[tokio::test]
async fn routing_by_subject_and_event_type() {
    let p = Arc::new(RecordingPusher::default());
    let t = engine(p.clone(), TransmitterOptions::new(ISS));
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let alice = SubjectId::email("alice@example.com");
    let ev = SecEvent::session_revoked(Some(1));
    // default_subjects NONE: nothing until added
    assert!(t.publish(&ev, &alice, None).await.unwrap().pushed.is_empty());
    t.add_subject(
        &ctx("a"),
        AddSubjectRequest {
            stream_id: c.stream_id.clone(),
            subject: alice.clone(),
            verified: None,
        },
    )
    .await
    .unwrap();
    let r = t.publish(&ev, &alice, Some("txn-1".into())).await.unwrap();
    assert_eq!(r.pushed.len(), 1);
    // complex subject containing alice also matches
    let cx: SubjectId = crate::subject::ComplexSubject::new()
        .with("user", alice.clone())
        .with("session", SubjectId::opaque("s"))
        .into();
    assert_eq!(t.publish(&ev, &cx, None).await.unwrap().pushed.len(), 1);
    // event type not requested
    let other = SecEvent::from_parts(uri::ACCOUNT_DISABLED, serde_json::json!({})).unwrap();
    assert!(t.publish(&other, &alice, None).await.unwrap().pushed.is_empty());
    // verify the pushed SET
    let (ep, token) = p.sent.lock().unwrap()[0].clone();
    assert_eq!(ep, "https://rp.example.com/events");
    let v = SetVerifier::new(ISS)
        .with_audience(["https://a.example.com"])
        .with_hs256(b"k")
        .unwrap();
    let set = v.verify(&token).unwrap();
    assert_eq!(set.claims.txn.as_deref(), Some("txn-1"));
    // remove subject
    t.remove_subject(
        &ctx("a"),
        RemoveSubjectRequest {
            stream_id: c.stream_id.clone(),
            subject: alice.clone(),
        },
    )
    .await
    .unwrap();
    assert!(t.publish(&ev, &alice, None).await.unwrap().pushed.is_empty());
}

#[tokio::test]
async fn default_subjects_all_respects_removal() {
    let mut o = TransmitterOptions::new(ISS);
    o.default_subjects = DefaultSubjects::All;
    let t = engine(Arc::default(), o);
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let bob = SubjectId::email("bob@example.com");
    let ev = SecEvent::session_revoked(None);
    assert_eq!(t.publish(&ev, &bob, None).await.unwrap().pushed.len(), 1);
    t.remove_subject(
        &ctx("a"),
        RemoveSubjectRequest {
            stream_id: c.stream_id,
            subject: bob.clone(),
        },
    )
    .await
    .unwrap();
    assert!(t.publish(&ev, &bob, None).await.unwrap().pushed.is_empty());
}

#[tokio::test]
async fn pause_holds_and_enable_flushes() {
    let p = Arc::new(RecordingPusher::default());
    let mut o = TransmitterOptions::new(ISS);
    o.default_subjects = DefaultSubjects::All;
    let t = engine(p.clone(), o);
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let s = |st| StreamStatus {
        stream_id: c.stream_id.clone(),
        status: st,
        reason: None,
    };
    t.update_status(&ctx("a"), s(StreamState::Paused)).await.unwrap();
    let r = t
        .publish(&SecEvent::session_revoked(None), &SubjectId::email("x@y"), None)
        .await
        .unwrap();
    assert_eq!(r.held.len(), 1);
    assert_eq!(p.sent.lock().unwrap().len(), 0);
    t.update_status(&ctx("a"), s(StreamState::Enabled)).await.unwrap();
    assert_eq!(p.sent.lock().unwrap().len(), 1);
    assert_eq!(
        t.get_status(&ctx("a"), &c.stream_id).await.unwrap().status,
        StreamState::Enabled
    );
}

#[tokio::test]
async fn transmitter_initiated_pause_sends_stream_updated_first() {
    let p = Arc::new(RecordingPusher::default());
    let t = engine(p.clone(), TransmitterOptions::new(ISS));
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    let r = t
        .set_status(&c.stream_id, StreamState::Paused, Some("maintenance".into()))
        .await
        .unwrap();
    assert_eq!(r.pushed.len(), 1);
    let token = p.sent.lock().unwrap()[0].1.clone();
    let v = SetVerifier::new(ISS).with_hs256(b"k").unwrap();
    let set = v.verify(&token).unwrap();
    assert_eq!(set.claims.sub_id, Some(SubjectId::opaque(c.stream_id.clone())));
    assert!(matches!(set.claims.event().unwrap(), SecEvent::StreamUpdated(_)));
    assert_eq!(
        t.get_status(&ctx("a"), &c.stream_id).await.unwrap().status,
        StreamState::Paused
    );
}

#[tokio::test]
async fn verification_and_rate_limit() {
    let p = Arc::new(RecordingPusher::default());
    let mut o = TransmitterOptions::new(ISS);
    o.min_verification_interval = Some(60);
    let t = engine(p.clone(), o);
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    let req = VerificationRequest {
        stream_id: c.stream_id.clone(),
        state: Some("st".into()),
    };
    assert_eq!(
        t.request_verification(&ctx("a"), req.clone())
            .await
            .unwrap()
            .pushed
            .len(),
        1
    );
    assert_eq!(
        t.request_verification(&ctx("a"), req).await.unwrap_err().status,
        429
    );
}

#[tokio::test]
async fn poll_queue_ack_and_errors() {
    let mut o = TransmitterOptions::new(ISS);
    o.default_subjects = DefaultSubjects::All;
    let t = engine(Arc::default(), o);
    let c = t
        .create_stream(
            &ctx("a"),
            StreamConfigRequest {
                events_requested: Some(vec![uri::SESSION_REVOKED.into()]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let ev = SecEvent::session_revoked(None);
    for i in 0..3 {
        t.publish(&ev, &SubjectId::opaque(format!("u{i}")), None)
            .await
            .unwrap();
    }
    let imm = |max| PollRequest {
        max_events: max,
        return_immediately: Some(true),
        ..Default::default()
    };
    let r1 = t.poll(&ctx("a"), &c.stream_id, imm(Some(2))).await.unwrap();
    assert_eq!((r1.sets.len(), r1.more_available), (2, Some(true)));
    // already delivered, not yet due for redelivery: only the third comes back
    let r2 = t.poll(&ctx("a"), &c.stream_id, imm(None)).await.unwrap();
    assert_eq!(r2.sets.len(), 1);
    let mut jtis: Vec<String> = r1.sets.keys().cloned().collect();
    let bad = r2.sets.keys().next().unwrap().clone();
    let mut errs = BTreeMap::new();
    errs.insert(
        bad.clone(),
        SetErrorResponse::new(SetErrorCode::InvalidKey, "bad"),
    );
    let ack = PollRequest {
        max_events: Some(0),
        return_immediately: Some(true),
        ack: Some(jtis.split_off(0)),
        set_errs: Some(errs),
    };
    assert!(
        t.poll(&ctx("a"), &c.stream_id, ack)
            .await
            .unwrap()
            .sets
            .is_empty()
    );
    assert_eq!(t.delivery_errors(&c.stream_id)[0].0, bad);
    // queue is empty now; a short long-poll times out empty
    let mut o2 = t.options().clone();
    o2.long_poll_timeout = Duration::from_millis(50);
    let r3 = t.poll(&ctx("a"), &c.stream_id, imm(None)).await.unwrap();
    assert!(r3.sets.is_empty() && r3.more_available.is_none());
}

#[tokio::test]
async fn push_rejection_is_reported() {
    let p = Arc::new(RecordingPusher {
        reject: true,
        ..Default::default()
    });
    let mut o = TransmitterOptions::new(ISS);
    o.default_subjects = DefaultSubjects::All;
    let t = engine(p, o);
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let r = t
        .publish(&SecEvent::session_revoked(None), &SubjectId::email("a@b"), None)
        .await
        .unwrap();
    assert_eq!(r.failed.len(), 1);
    assert_eq!(t.delivery_errors(&c.stream_id).len(), 1);
}

#[test]
fn bearer_auth() {
    let a = StaticBearerAuth::new().with_token("t1", ctx("a"));
    assert_eq!(a.authenticate(Some("Bearer t1")).unwrap().receiver_id, "a");
    assert!(a.authenticate(Some("Basic t1")).is_none());
    assert!(a.authenticate(None).is_none());
}

#[test]
fn configuration_is_valid() {
    let t = engine(Arc::default(), TransmitterOptions::new(ISS));
    let cfg = t.configuration();
    let f = cfg.validate(Some(ISS), &Default::default());
    assert!(f.iter().all(|x| !x.error), "{f:?}");
    assert_eq!(
        cfg.configuration_endpoint.as_deref(),
        Some("https://tr.example.com/ssf/stream")
    );
}

struct SlowPusher {
    delay: Duration,
    calls: StdMutex<usize>,
}

impl SetPusher for SlowPusher {
    fn push<'a>(
        &'a self,
        _e: &'a str,
        _a: Option<&'a str>,
        _s: &'a str,
    ) -> BoxFuture<'a, Result<(), PushError>> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            *self.calls.lock().unwrap() += 1;
            Ok(())
        })
    }
}

#[tokio::test]
async fn slow_receivers_are_pushed_concurrently() {
    // Regression: publish() used to push stream by stream, so N slow receivers cost N timeouts.
    let p = Arc::new(SlowPusher {
        delay: Duration::from_millis(400),
        calls: StdMutex::new(0),
    });
    let mut o = TransmitterOptions::new(ISS);
    o.default_subjects = DefaultSubjects::All;
    let t =
        Transmitter::new(o, MemoryStore::new(), SetSigner::hs256(b"k", None).unwrap()).with_pusher(p.clone());
    for i in 0..5 {
        t.create_stream(&ctx(&format!("r{i}")), push_req(&[uri::SESSION_REVOKED]))
            .await
            .unwrap();
    }
    let start = std::time::Instant::now();
    let r = t
        .publish(&SecEvent::session_revoked(None), &SubjectId::email("a@b"), None)
        .await
        .unwrap();
    let elapsed = start.elapsed();
    assert_eq!(r.pushed.len(), 5);
    assert_eq!(*p.calls.lock().unwrap(), 5);
    assert!(
        elapsed < Duration::from_millis(1500),
        "sequential delivery took {elapsed:?}"
    );
}

#[tokio::test]
async fn ssrf_push_endpoints_rejected_by_default() {
    let t = engine(Arc::default(), TransmitterOptions::new(ISS));
    for ep in [
        "http://rp.example.com/events",
        "https://127.0.0.1/events",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/events",
        "https://[::1]/events",
        "https://100.64.1.1/events",
    ] {
        let req = StreamConfigRequest {
            delivery: Some(Delivery::push(ep, None)),
            ..Default::default()
        };
        assert_eq!(
            t.create_stream(&ctx("a"), req).await.unwrap_err().status,
            400,
            "{ep}"
        );
    }
    // PATCH cannot sneak an internal endpoint in either.
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    let patch = StreamConfigRequest {
        stream_id: Some(c.stream_id),
        delivery: Some(Delivery::push("https://192.168.0.10/x", None)),
        ..Default::default()
    };
    assert_eq!(t.update_stream(&ctx("a"), patch).await.unwrap_err().status, 400);
    // Explicit local-development opt-in allows it.
    let mut o = TransmitterOptions::new(ISS);
    o.endpoint_policy = EndpointPolicy::allow_local_development();
    let dev = engine(Arc::default(), o);
    let req = StreamConfigRequest {
        delivery: Some(Delivery::push("http://127.0.0.1:8081/e", None)),
        ..Default::default()
    };
    assert!(dev.create_stream(&ctx("a"), req).await.is_ok());
}

#[tokio::test]
async fn default_min_verification_interval_is_60s() {
    let t = engine(Arc::default(), TransmitterOptions::new(ISS));
    assert_eq!(t.options().min_verification_interval, Some(60));
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    assert_eq!(c.min_verification_interval, Some(60));
    let req = VerificationRequest {
        stream_id: c.stream_id.clone(),
        state: None,
    };
    t.request_verification(&ctx("a"), req.clone()).await.unwrap();
    assert_eq!(
        t.request_verification(&ctx("a"), req).await.unwrap_err().status,
        429
    );
}
