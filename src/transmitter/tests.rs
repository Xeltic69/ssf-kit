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

// --- inactivity_timeout enforcement (SSF 1.0 8.1.1) ---

fn inactive_opts(action: InactivityAction) -> TransmitterOptions {
    let mut o = TransmitterOptions::new(ISS);
    o.inactivity_timeout = Some(100);
    o.inactivity_action = action;
    o
}

async fn backdate(t: &Transmitter<MemoryStore>, id: &str, secs: i64) -> i64 {
    let mut rec = t.store().get(id).await.unwrap().unwrap();
    rec.last_activity -= secs;
    let at = rec.last_activity;
    t.store().update(rec).await.unwrap();
    at
}

#[tokio::test]
async fn inactivity_pauses_after_timeout_and_sends_stream_updated() {
    let p = Arc::new(RecordingPusher::default());
    let t = engine(p.clone(), inactive_opts(InactivityAction::Pause));
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    assert_eq!(c.inactivity_timeout, Some(100));
    let last = t.store().get(&c.stream_id).await.unwrap().unwrap().last_activity;

    let r = t.expire_inactive_at(last + 99).await.unwrap();
    assert!(r.paused.is_empty() && r.events.pushed.is_empty());

    let r = t.expire_inactive_at(last + 100).await.unwrap();
    assert_eq!(r.paused, vec![c.stream_id.clone()]);
    assert_eq!(r.events.pushed.len(), 1);
    let token = p.sent.lock().unwrap()[0].1.clone();
    let set = SetVerifier::new(ISS)
        .with_hs256(b"k")
        .unwrap()
        .verify(&token)
        .unwrap();
    match set.claims.event().unwrap() {
        SecEvent::StreamUpdated(u) => {
            assert_eq!(u.status.0, StreamState::Paused);
            assert!(u.reason.unwrap().contains("inactivity"));
        }
        other => panic!("unexpected event {other:?}"),
    }
    let rec = t.store().get(&c.stream_id).await.unwrap().unwrap();
    assert_eq!(rec.status, StreamState::Paused);
    // The transmitter-initiated change is not receiver activity.
    assert_eq!(rec.last_activity, last);

    // Already paused: nothing happens again.
    let r = t.expire_inactive_at(last + 1000).await.unwrap();
    assert!(r.paused.is_empty());
    assert_eq!(p.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn inactivity_counter_restarts_on_receiver_activity() {
    let t = engine(Arc::default(), inactive_opts(InactivityAction::Pause));
    let poll = t
        .create_stream(&ctx("a"), StreamConfigRequest::default())
        .await
        .unwrap();
    let push = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    let idle = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    for id in [&poll.stream_id, &push.stream_id, &idle.stream_id] {
        backdate(&t, id, 500).await;
    }
    // Poll stream: polling is activity.
    t.poll(
        &ctx("a"),
        &poll.stream_id,
        PollRequest {
            return_immediately: Some(true),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    // Push stream: a management call referencing the stream is activity.
    t.get_status(&ctx("a"), &push.stream_id).await.unwrap();

    let r = t.expire_inactive().await.unwrap();
    assert_eq!(r.paused, vec![idle.stream_id.clone()]);

    // A receiver re-enabling the stream restarts the counter too.
    t.update_status(
        &ctx("a"),
        StreamStatus {
            stream_id: idle.stream_id.clone(),
            status: StreamState::Enabled,
            reason: None,
        },
    )
    .await
    .unwrap();
    assert!(t.expire_inactive().await.unwrap().paused.is_empty());
}

#[tokio::test]
async fn inactivity_disable_and_delete_actions() {
    let p = Arc::new(RecordingPusher::default());
    let t = engine(p.clone(), inactive_opts(InactivityAction::Disable));
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    let last = backdate(&t, &c.stream_id, 0).await;
    let r = t.expire_inactive_at(last + 100).await.unwrap();
    assert_eq!(r.disabled, vec![c.stream_id.clone()]);
    assert_eq!(
        r.events.pushed.len(),
        1,
        "stream-updated is sent before disabling"
    );
    assert_eq!(
        t.store().get(&c.stream_id).await.unwrap().unwrap().status,
        StreamState::Disabled
    );
    assert!(
        t.expire_inactive_at(last + 500)
            .await
            .unwrap()
            .disabled
            .is_empty()
    );

    let p = Arc::new(RecordingPusher::default());
    let t = engine(p.clone(), inactive_opts(InactivityAction::Delete));
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    let last = backdate(&t, &c.stream_id, 0).await;
    let r = t.expire_inactive_at(last + 100).await.unwrap();
    assert_eq!(r.deleted, vec![c.stream_id.clone()]);
    assert!(t.store().get(&c.stream_id).await.unwrap().is_none());
    assert!(p.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn streams_without_inactivity_timeout_never_expire() {
    let t = engine(Arc::default(), TransmitterOptions::new(ISS));
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    assert_eq!(c.inactivity_timeout, None);
    let r = t.expire_inactive_at(i64::MAX).await.unwrap();
    assert!(r.paused.is_empty() && r.disabled.is_empty() && r.deleted.is_empty());
}

// --- retained failed pushes ---

#[derive(Default)]
struct FlakyPusher {
    down: std::sync::atomic::AtomicBool,
    sent: StdMutex<Vec<String>>,
    /// Milliseconds every push takes.
    delay_ms: std::sync::atomic::AtomicU64,
}

impl SetPusher for FlakyPusher {
    fn push<'a>(
        &'a self,
        _e: &'a str,
        _a: Option<&'a str>,
        set: &'a str,
    ) -> BoxFuture<'a, Result<(), PushError>> {
        Box::pin(async move {
            let delay = self.delay_ms.load(std::sync::atomic::Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
            if self.down.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(PushError::Http(503));
            }
            self.sent.lock().unwrap().push(set.to_string());
            Ok(())
        })
    }
}

fn flaky_engine(p: Arc<FlakyPusher>, retain: bool) -> Transmitter<MemoryStore> {
    let mut o = TransmitterOptions::new(ISS);
    o.default_subjects = DefaultSubjects::All;
    o.retain_failed_pushes = retain;
    Transmitter::new(o, MemoryStore::new(), SetSigner::hs256(b"k", None).unwrap()).with_pusher(p)
}

fn jti_of(token: &str) -> String {
    let set = SetVerifier::new(ISS)
        .with_hs256(b"k")
        .unwrap()
        .verify(token)
        .unwrap();
    set.claims.jti.unwrap()
}

#[tokio::test]
async fn failed_pushes_are_retained_and_retried_in_order() {
    let p = Arc::new(FlakyPusher::default());
    let t = flaky_engine(p.clone(), true);
    t.create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    p.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut jtis = Vec::new();
    for i in 0..3 {
        let r = t
            .publish(
                &SecEvent::session_revoked(None),
                &SubjectId::opaque(format!("u{i}")),
                None,
            )
            .await
            .unwrap();
        assert_eq!(r.failed.len(), 1);
        assert_eq!(r.retained.len(), 1);
        jtis.push(r.retained[0].1.clone());
    }
    // Still down: the first retry fails, everything stays kept.
    let r = t.retry_retained().await.unwrap();
    assert_eq!((r.failed.len(), r.retained.len(), r.pushed.len()), (1, 1, 0));

    p.down.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = t.retry_retained().await.unwrap();
    assert_eq!(r.pushed.len(), 3);
    let sent: Vec<String> = p.sent.lock().unwrap().iter().map(|s| jti_of(s)).collect();
    assert_eq!(sent, jtis, "retained SETs are delivered oldest first");
    assert!(t.retry_retained().await.unwrap().pushed.is_empty());
}

#[tokio::test]
async fn retained_sets_follow_stream_status() {
    let p = Arc::new(FlakyPusher::default());
    let t = flaky_engine(p.clone(), true);
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    p.down.store(true, std::sync::atomic::Ordering::SeqCst);
    t.publish(&SecEvent::session_revoked(None), &SubjectId::opaque("u"), None)
        .await
        .unwrap();
    p.down.store(false, std::sync::atomic::Ordering::SeqCst);
    let s = |st| StreamStatus {
        stream_id: c.stream_id.clone(),
        status: st,
        reason: None,
    };
    // Paused streams are skipped by retry_retained; re-enabling delivers the kept SET.
    t.update_status(&ctx("a"), s(StreamState::Paused)).await.unwrap();
    assert!(t.retry_retained().await.unwrap().pushed.is_empty());
    t.update_status(&ctx("a"), s(StreamState::Enabled)).await.unwrap();
    assert_eq!(p.sent.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn non_retryable_or_disabled_retention_drops_failed_pushes() {
    // Rejected (RFC 8935 error body) is never retained.
    let rp = Arc::new(RecordingPusher {
        reject: true,
        ..Default::default()
    });
    let mut o = TransmitterOptions::new(ISS);
    o.default_subjects = DefaultSubjects::All;
    let t = engine(rp, o);
    t.create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let r = t
        .publish(&SecEvent::session_revoked(None), &SubjectId::opaque("u"), None)
        .await
        .unwrap();
    assert_eq!((r.failed.len(), r.retained.len()), (1, 0));

    // Retention switched off.
    let p = Arc::new(FlakyPusher::default());
    let t = flaky_engine(p.clone(), false);
    t.create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    p.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = t
        .publish(&SecEvent::session_revoked(None), &SubjectId::opaque("u"), None)
        .await
        .unwrap();
    assert_eq!((r.failed.len(), r.retained.len()), (1, 0));
    p.down.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(t.retry_retained().await.unwrap().pushed.is_empty());
}

// --- regressions for the 0.3.0 review ---

#[tokio::test]
async fn failed_stream_updated_is_not_replayed_after_receiver_re_enables() {
    let p = Arc::new(FlakyPusher::default());
    let mut o = inactive_opts(InactivityAction::Pause);
    o.retain_failed_pushes = true;
    let t =
        Transmitter::new(o, MemoryStore::new(), SetSigner::hs256(b"k", None).unwrap()).with_pusher(p.clone());
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    let last = backdate(&t, &c.stream_id, 0).await;
    p.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = t.expire_inactive_at(last + 100).await.unwrap();
    assert_eq!(r.paused, vec![c.stream_id.clone()]);
    assert_eq!((r.events.failed.len(), r.events.retained.len()), (1, 0));

    // The receiver comes back and re-enables the stream: no stale "paused" event follows.
    p.down.store(false, std::sync::atomic::Ordering::SeqCst);
    t.update_status(
        &ctx("a"),
        StreamStatus {
            stream_id: c.stream_id.clone(),
            status: StreamState::Enabled,
            reason: None,
        },
    )
    .await
    .unwrap();
    assert!(p.sent.lock().unwrap().is_empty());
    assert!(t.retry_retained().await.unwrap().pushed.is_empty());

    // Same for an explicit transmitter-initiated pause whose push fails.
    p.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = t
        .set_status(&c.stream_id, StreamState::Paused, None)
        .await
        .unwrap();
    assert_eq!((r.failed.len(), r.retained.len()), (1, 0));
    assert!(t.store().take_held(&c.stream_id).await.unwrap().is_empty());
}

#[tokio::test]
async fn disabling_a_paused_stream_sends_no_event() {
    let p = Arc::new(RecordingPusher::default());
    let t = engine(p.clone(), inactive_opts(InactivityAction::Disable));
    let c = t.create_stream(&ctx("a"), push_req(&[])).await.unwrap();
    t.update_status(
        &ctx("a"),
        StreamStatus {
            stream_id: c.stream_id.clone(),
            status: StreamState::Paused,
            reason: None,
        },
    )
    .await
    .unwrap();
    let last = backdate(&t, &c.stream_id, 0).await;
    let r = t.expire_inactive_at(last + 100).await.unwrap();
    assert_eq!(r.disabled, vec![c.stream_id.clone()]);
    assert!(r.events.pushed.is_empty() && r.events.failed.is_empty());
    assert!(p.sent.lock().unwrap().is_empty(), "no event over a paused stream");
    assert_eq!(
        t.store().get(&c.stream_id).await.unwrap().unwrap().status,
        StreamState::Disabled
    );
}

#[tokio::test]
async fn retry_keeps_queue_in_order_when_retention_is_off() {
    // Kept SETs from an earlier run (e.g. FileStore with retention on), retention now off.
    let p = Arc::new(FlakyPusher::default());
    let t = flaky_engine(p.clone(), false);
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let jtis: Vec<String> = (0..3).map(|i| format!("j{i}")).collect();
    for j in &jtis {
        t.store()
            .hold(
                &c.stream_id,
                QueuedSet {
                    jti: j.clone(),
                    token: format!("tok-{j}"),
                    delivered_at: None,
                },
            )
            .await
            .unwrap();
    }
    p.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = t.retry_retained().await.unwrap();
    assert_eq!(r.failed.len(), 1, "stops at the first renewed failure");
    let held = t.store().take_held(&c.stream_id).await.unwrap();
    let kept: Vec<String> = held.iter().map(|s| s.jti.clone()).collect();
    assert_eq!(kept, jtis, "all SETs stay kept, in order");
    for s in held {
        t.store().hold(&c.stream_id, s).await.unwrap();
    }
    p.down.store(false, std::sync::atomic::Ordering::SeqCst);
    let r = t.retry_retained().await.unwrap();
    assert_eq!(r.pushed.len(), 3);
    assert_eq!(
        *p.sent.lock().unwrap(),
        vec!["tok-j0".to_string(), "tok-j1".into(), "tok-j2".into()]
    );
}

#[test]
fn zero_inactivity_timeout_is_rejected() {
    let mut o = TransmitterOptions::new(ISS);
    assert!(o.validate().is_ok());
    o.inactivity_timeout = Some(0);
    assert!(o.validate().is_err());
    let r = std::panic::catch_unwind(|| {
        Transmitter::new(o, MemoryStore::new(), SetSigner::hs256(b"k", None).unwrap())
    });
    assert!(r.is_err());
}

#[tokio::test]
async fn deleting_a_stream_wakes_pending_long_polls_with_404() {
    for via_inactivity in [false, true] {
        let mut o = inactive_opts(InactivityAction::Delete);
        o.long_poll_timeout = Duration::from_secs(3);
        let t = engine(Arc::default(), o);
        let c = t
            .create_stream(&ctx("a"), StreamConfigRequest::default())
            .await
            .unwrap();
        let receiver = ctx("a");
        let start = std::time::Instant::now();
        let (polled, ()) = tokio::join!(t.poll(&receiver, &c.stream_id, PollRequest::default()), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if via_inactivity {
                let last = backdate(&t, &c.stream_id, 0).await;
                let r = t.expire_inactive_at(last + 100).await.unwrap();
                assert_eq!(r.deleted.len(), 1);
            } else {
                t.delete_stream(&ctx("a"), &c.stream_id).await.unwrap();
            }
        });
        assert_eq!(polled.unwrap_err().status, 404);
        assert!(start.elapsed() < Duration::from_secs(2), "woken, not timed out");
    }
}

async fn hold_tokens(t: &Transmitter<MemoryStore>, stream_id: &str, n: usize) -> Vec<String> {
    let mut jtis = Vec::new();
    for i in 0..n {
        let jti = format!("j{i}");
        t.store()
            .hold(
                stream_id,
                QueuedSet {
                    jti: jti.clone(),
                    token: format!("tok-{jti}"),
                    delivered_at: None,
                },
            )
            .await
            .unwrap();
        jtis.push(jti);
    }
    jtis
}

async fn held_jtis(t: &Transmitter<MemoryStore>, stream_id: &str) -> Vec<String> {
    t.store()
        .peek_held(stream_id)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.jti)
        .collect()
}

/// Regression (0.3.1): a retry pass used the record read when it started and kept pushing after
/// the receiver had paused the stream (SSF 1.0 8.1.2.1).
#[tokio::test]
async fn retry_stops_when_the_receiver_pauses_the_stream() {
    let p = Arc::new(FlakyPusher::default());
    p.delay_ms.store(100, std::sync::atomic::Ordering::SeqCst);
    let t = flaky_engine(p.clone(), true);
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let jtis = hold_tokens(&t, &c.stream_id, 5).await;
    let pause = StreamStatus {
        stream_id: c.stream_id.clone(),
        status: StreamState::Paused,
        reason: None,
    };
    let (r, ()) = tokio::join!(t.retry_retained(), async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        t.update_status(&ctx("a"), pause).await.unwrap();
    });
    let r = r.unwrap();
    assert_eq!(
        r.pushed.len(),
        2,
        "the push in flight finishes, then the pass stops"
    );
    assert_eq!(held_jtis(&t, &c.stream_id).await, jtis[2..].to_vec());
}

/// Regression (0.3.1): a publish that failed during a retry pass was kept before the pass wrote
/// back the older SETs, reversing their order.
#[tokio::test]
async fn failure_during_a_retry_pass_keeps_the_queue_order() {
    let p = Arc::new(FlakyPusher::default());
    p.down.store(true, std::sync::atomic::Ordering::SeqCst);
    p.delay_ms.store(100, std::sync::atomic::Ordering::SeqCst);
    let t = flaky_engine(p.clone(), true);
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let mut jtis = hold_tokens(&t, &c.stream_id, 2).await;
    let (r, published) = tokio::join!(t.retry_retained(), async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        t.publish(&SecEvent::session_revoked(None), &SubjectId::opaque("u"), None)
            .await
            .unwrap()
    });
    assert_eq!(r.unwrap().failed.len(), 1);
    jtis.push(published.retained[0].1.clone());
    assert_eq!(held_jtis(&t, &c.stream_id).await, jtis, "oldest first");
}

/// Regression (0.3.0): set_status wrote back the record it read before pushing the
/// stream-updated event, losing receiver changes made during the push.
#[tokio::test]
async fn set_status_keeps_changes_made_while_the_event_is_pushed() {
    let p = Arc::new(FlakyPusher::default());
    p.delay_ms.store(200, std::sync::atomic::Ordering::SeqCst);
    let mut o = TransmitterOptions::new(ISS);
    o.default_subjects = DefaultSubjects::None;
    let t =
        Transmitter::new(o, MemoryStore::new(), SetSigner::hs256(b"k", None).unwrap()).with_pusher(p.clone());
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let subject = SubjectId::opaque("added-during-push");
    let (r, ()) = tokio::join!(t.set_status(&c.stream_id, StreamState::Paused, None), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        t.add_subject(
            &ctx("a"),
            AddSubjectRequest {
                stream_id: c.stream_id.clone(),
                subject: subject.clone(),
                verified: None,
            },
        )
        .await
        .unwrap();
    });
    assert_eq!(r.unwrap().pushed.len(), 1);
    let rec = t.store().get(&c.stream_id).await.unwrap().unwrap();
    assert_eq!(rec.status, StreamState::Paused);
    assert!(
        rec.subjects.contains(&subject),
        "the concurrent add_subject is kept"
    );
}

/// Regression (0.3.0): expire_inactive_at decided from a list() snapshot, so receiver activity
/// while an earlier stream's stream-updated event was pushed did not stop the pause.
#[tokio::test]
async fn expiry_rechecks_activity_before_pausing_each_stream() {
    let p = Arc::new(FlakyPusher::default());
    p.delay_ms.store(200, std::sync::atomic::Ordering::SeqCst);
    let mut o = inactive_opts(InactivityAction::Pause);
    o.default_subjects = DefaultSubjects::All;
    let t =
        Transmitter::new(o, MemoryStore::new(), SetSigner::hs256(b"k", None).unwrap()).with_pusher(p.clone());
    let mut ids = Vec::new();
    for _ in 0..2 {
        let c = t
            .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
            .await
            .unwrap();
        ids.push(c.stream_id);
    }
    let mut last = 0;
    for id in &ids {
        last = backdate(&t, id, 1000).await;
    }
    let order: Vec<String> = t
        .store()
        .list(None)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.config.stream_id)
        .collect();
    let second = order[1].clone();
    let now = last + 1000;
    let (r, ()) = tokio::join!(t.expire_inactive_at(now), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Receiver activity on the second stream, stamped with the evaluation time.
        let mut rec = t.store().get(&second).await.unwrap().unwrap();
        rec.last_activity = now;
        t.store().update(rec).await.unwrap();
    });
    let r = r.unwrap();
    assert_eq!(r.paused, vec![order[0].clone()]);
    let rec = t.store().get(&second).await.unwrap().unwrap();
    assert_eq!(rec.status, StreamState::Enabled);
}

#[tokio::test]
async fn held_queue_limit() {
    let p = Arc::new(FlakyPusher::default());
    p.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = flaky_engine(p.clone(), true).with_max_held(2);
    let c = t
        .create_stream(&ctx("a"), push_req(&[uri::SESSION_REVOKED]))
        .await
        .unwrap();
    let mut retained = 0;
    for i in 0..4 {
        let r = t
            .publish(
                &SecEvent::session_revoked(None),
                &SubjectId::opaque(format!("u{i}")),
                None,
            )
            .await
            .unwrap();
        assert_eq!(r.failed.len(), 1);
        retained += r.retained.len();
    }
    assert_eq!(retained, 2);
    assert_eq!(t.store().held_len(&c.stream_id).await.unwrap(), 2);
    // A paused stream with a full queue reports further SETs as failed instead of holding them.
    t.update_status(
        &ctx("a"),
        StreamStatus {
            stream_id: c.stream_id.clone(),
            status: StreamState::Paused,
            reason: None,
        },
    )
    .await
    .unwrap();
    let r = t
        .publish(&SecEvent::session_revoked(None), &SubjectId::opaque("x"), None)
        .await
        .unwrap();
    assert!(r.held.is_empty());
    assert_eq!(r.failed.len(), 1);
    assert_eq!(t.store().held_len(&c.stream_id).await.unwrap(), 2);
}

#[test]
fn try_new_returns_the_validation_error() {
    let mut o = TransmitterOptions::new(ISS);
    o.inactivity_timeout = Some(0);
    let r = Transmitter::try_new(o, MemoryStore::new(), SetSigner::hs256(b"k", None).unwrap());
    assert!(r.unwrap_err().contains("inactivity_timeout"));
}
