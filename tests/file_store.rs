//! `FileStore` persistence: streams, poll queues and held SETs survive a restart.

use ssf_kit::config::DefaultSubjects;
use ssf_kit::event::{SecEvent, uri};
use ssf_kit::set::SetSigner;
use ssf_kit::stream::StreamConfigRequest;
use ssf_kit::stream::StreamConfiguration;
use ssf_kit::subject::SubjectId;
use ssf_kit::transmitter::{
    FileStore, MemoryStore, QueuedSet, ReceiverContext, StreamRecord, StreamStore, Transmitter,
    TransmitterOptions,
};
use ssf_kit::{Audience, delivery::PollRequest};

const ISS: &str = "https://tr.example.com";

fn ctx() -> ReceiverContext {
    ReceiverContext {
        receiver_id: "rp".into(),
        audience: Audience::One("https://rp.example.com".into()),
    }
}

fn engine(path: &std::path::Path) -> Transmitter<FileStore> {
    let mut o = TransmitterOptions::new(ISS);
    o.default_subjects = DefaultSubjects::All;
    Transmitter::new(
        o,
        FileStore::open(path).unwrap(),
        SetSigner::hs256(b"k", None).unwrap(),
    )
}

fn poll_now() -> PollRequest {
    PollRequest {
        return_immediately: Some(true),
        ..Default::default()
    }
}

/// A private temp directory that is removed when dropped.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ssf-kit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self) -> std::path::PathBuf {
        self.0.join("store.json")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn set(jti: &str) -> QueuedSet {
    QueuedSet {
        jti: jti.into(),
        token: format!("token-{jti}"),
        delivered_at: None,
    }
}

fn record(id: &str, auth: Option<&str>) -> StreamRecord {
    let mut config: StreamConfiguration = serde_json::from_value(serde_json::json!({
        "stream_id": id,
        "iss": ISS,
        "aud": "https://rp.example.com",
        "events_supported": [uri::SESSION_REVOKED],
        "events_requested": [uri::SESSION_REVOKED],
        "events_delivered": [uri::SESSION_REVOKED],
        "delivery": {
            "method": "urn:ietf:rfc:8935",
            "endpoint_url": "https://rp.example.com/push"
        }
    }))
    .unwrap();
    config.delivery.authorization_header = auth.map(str::to_string);
    StreamRecord {
        config,
        owner: "rp".into(),
        status: ssf_kit::event::StreamState::Enabled,
        reason: None,
        subjects: vec![],
        removed: vec![],
        last_verification: None,
        last_activity: 0,
    }
}

#[tokio::test]
async fn streams_and_queued_sets_survive_restart() {
    let dir = TempDir::new("restart");
    let path = dir.path();
    let stream_id;
    let jti;
    {
        let t = engine(&path);
        let c = t
            .create_stream(
                &ctx(),
                StreamConfigRequest {
                    events_requested: Some(vec![uri::SESSION_REVOKED.into()]),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        stream_id = c.stream_id;
        t.publish(
            &SecEvent::session_revoked(Some(1)),
            &SubjectId::email("a@example.com"),
            None,
        )
        .await
        .unwrap();
        // Delivered once but not acknowledged: must be queued again after the restart.
        let r = t.poll(&ctx(), &stream_id, poll_now()).await.unwrap();
        assert_eq!(r.sets.len(), 1);
        jti = r.sets.keys().next().unwrap().clone();
    }
    // "Restart": a fresh engine on the same file.
    let t = engine(&path);
    assert_eq!(t.list_streams(&ctx()).await.unwrap().len(), 1);
    let ack = PollRequest {
        ack: Some(vec![jti.clone()]),
        ..poll_now()
    };
    // Not yet eligible for redelivery (delivered just now), then acknowledged.
    assert!(
        t.poll(&ctx(), &stream_id, poll_now())
            .await
            .unwrap()
            .sets
            .is_empty()
    );
    t.poll(&ctx(), &stream_id, ack).await.unwrap();
    drop(t);
    // The acknowledgement was persisted too.
    let store = FileStore::open(&path).unwrap();
    let (left, _) = store
        .fetch(&stream_id, None, i64::MAX / 2, i64::MAX / 2)
        .await
        .unwrap();
    assert!(left.is_empty());
    assert_eq!(store.list(None).await.unwrap().len(), 1);
    // Deleting the stream persists as well.
    assert!(store.delete(&stream_id).await.unwrap());
    assert!(
        FileStore::open(&path)
            .unwrap()
            .list(None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_no_temp_files(&path);
}

#[tokio::test]
async fn corrupt_or_unknown_version_file_is_an_error_and_not_overwritten() {
    let dir = TempDir::new("corrupt");
    let path = dir.path();
    std::fs::write(&path, b"{ not json").unwrap();
    assert!(FileStore::open(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"{ not json");
    std::fs::write(&path, br#"{"version":99,"streams":[]}"#).unwrap();
    assert!(FileStore::open(&path).unwrap_err().0.contains("version"));
    // A future version with a different shape is still reported as a version problem.
    std::fs::write(&path, br#"{"version":2,"streams":{}}"#).unwrap();
    let err = FileStore::open(&path).unwrap_err().0;
    assert!(err.contains("unsupported store file version 2"), "{err}");
    // Unknown fields are rejected instead of being silently dropped on the next rewrite.
    std::fs::write(&path, br#"{"version":1,"streams":[],"extra":1}"#).unwrap();
    assert!(FileStore::open(&path).unwrap_err().0.contains("extra"));
    assert_eq!(
        std::fs::read(&path).unwrap(),
        br#"{"version":1,"streams":[],"extra":1}"#
    );
}

fn assert_no_temp_files(path: &std::path::Path) {
    let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
}

#[tokio::test]
async fn missing_file_starts_empty_and_matches_memory_store_behaviour() {
    let dir = TempDir::new("empty");
    let path = dir.path();
    let file = FileStore::open(&path).unwrap();
    let mem = MemoryStore::new();
    assert_eq!(file.list(None).await.unwrap(), mem.list(None).await.unwrap());
    assert!(!path.exists(), "no file is written before the first change");
    assert!(!file.delete("nope").await.unwrap());
    assert!(!path.exists());
}

#[tokio::test]
async fn held_sets_survive_restart_in_order() {
    let dir = TempDir::new("held");
    let path = dir.path();
    {
        let store = FileStore::open(&path).unwrap();
        store.hold("s1", set("a")).await.unwrap();
        store.hold("s1", set("b")).await.unwrap();
        store.hold("s2", set("c")).await.unwrap();
    }
    let store = FileStore::open(&path).unwrap();
    let held: Vec<_> = store
        .take_held("s1")
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.jti)
        .collect();
    assert_eq!(held, ["a", "b"]);
    drop(store);
    // Taking the held SETs was persisted: s1 is empty after another restart, s2 is untouched.
    let store = FileStore::open(&path).unwrap();
    assert!(store.take_held("s1").await.unwrap().is_empty());
    assert_eq!(store.take_held("s2").await.unwrap().len(), 1);
}

#[tokio::test]
async fn open_rejects_a_missing_parent_directory() {
    let dir = TempDir::new("noparent");
    let path = dir.0.join("missing").join("store.json");
    let err = FileStore::open(&path).unwrap_err().0;
    assert!(err.contains("does not exist"), "{err}");
}

#[tokio::test]
async fn failed_write_is_rolled_back_and_reported() {
    let dir = TempDir::new("rollback");
    let sub = dir.0.join("sub");
    std::fs::create_dir(&sub).unwrap();
    let path = sub.join("store.json");
    let store = FileStore::open(&path).unwrap();
    store.insert(record("ok", None)).await.unwrap();
    store.enqueue("ok", set("kept")).await.unwrap();
    // Make writes fail: the directory disappears.
    std::fs::remove_dir_all(&sub).unwrap();
    assert!(store.enqueue("ok", set("lost")).await.is_err());
    assert!(store.insert(record("lost", None)).await.is_err());
    assert!(store.get("lost").await.unwrap().is_none());
    assert!(store.ack("ok", &["kept".to_string()]).await.is_err());
    // The directory comes back: only changes that succeeded are persisted.
    std::fs::create_dir(&sub).unwrap();
    store.insert(record("later", None)).await.unwrap();
    drop(store);
    let reopened = FileStore::open(&path).unwrap();
    let ids: Vec<_> = reopened
        .list(None)
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.config.stream_id)
        .collect();
    assert_eq!(ids, ["later", "ok"]);
    let (queued, _) = reopened.fetch("ok", None, 10, 10).await.unwrap();
    assert_eq!(
        queued.iter().map(|s| s.jti.as_str()).collect::<Vec<_>>(),
        ["kept"]
    );
    assert_no_temp_files(&path);
}

#[tokio::test]
async fn deleting_an_unknown_stream_with_leftover_queues_persists_the_removal() {
    let dir = TempDir::new("leftover");
    let path = dir.path();
    let store = FileStore::open(&path).unwrap();
    store.enqueue("ghost", set("x")).await.unwrap();
    store.hold("ghost", set("y")).await.unwrap();
    assert!(!store.delete("ghost").await.unwrap());
    drop(store);
    let store = FileStore::open(&path).unwrap();
    assert!(store.fetch("ghost", None, 10, 10).await.unwrap().0.is_empty());
    assert!(store.take_held("ghost").await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_writers_never_lose_or_tear_data() {
    let dir = TempDir::new("concurrent");
    let path = dir.path();
    let store = std::sync::Arc::new(FileStore::open(&path).unwrap());
    let mut tasks = Vec::new();
    for i in 0..32 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            store.enqueue("s", set(&format!("j{i}"))).await.unwrap();
            store.insert(record(&format!("stream{i}"), None)).await.unwrap();
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    drop(store);
    let store = FileStore::open(&path).unwrap();
    assert_eq!(store.list(None).await.unwrap().len(), 32);
    let (queued, _) = store.fetch("s", None, 10, 10).await.unwrap();
    assert_eq!(queued.len(), 32);
    assert_no_temp_files(&path);
}

#[tokio::test]
async fn push_credentials_are_stored_but_the_file_is_owner_only_on_unix() {
    let dir = TempDir::new("perms");
    let path = dir.path();
    let store = FileStore::open(&path).unwrap();
    store.insert(record("p", Some("Bearer s3cret"))).await.unwrap();
    // Documented behaviour: the file holds the push authorization header.
    assert!(std::fs::read_to_string(&path).unwrap().contains("Bearer s3cret"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Still owner-only after a rewrite.
        store.update(record("p", Some("Bearer other"))).await.unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

/// Push transport that fails with 503 until switched on.
#[derive(Default)]
struct SwitchPusher {
    up: std::sync::atomic::AtomicBool,
    sent: std::sync::Mutex<usize>,
}

impl ssf_kit::transmitter::SetPusher for SwitchPusher {
    fn push<'a>(
        &'a self,
        _endpoint: &'a str,
        _authorization: Option<&'a str>,
        _set: &'a str,
    ) -> ssf_kit::transmitter::BoxFuture<'a, Result<(), ssf_kit::delivery::PushError>> {
        Box::pin(async move {
            if !self.up.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(ssf_kit::delivery::PushError::Http(503));
            }
            *self.sent.lock().unwrap() += 1;
            Ok(())
        })
    }
}

#[tokio::test]
async fn failed_pushes_retained_before_a_restart_are_retried_after_it() {
    let dir = TempDir::new("retained");
    let path = dir.path();
    let down = std::sync::Arc::new(SwitchPusher::default());
    let t = engine(&path).with_pusher(down);
    let req = StreamConfigRequest {
        delivery: Some(ssf_kit::stream::Delivery::push(
            "https://rp.example.com/events",
            None,
        )),
        events_requested: Some(vec![uri::SESSION_REVOKED.into()]),
        ..Default::default()
    };
    t.create_stream(&ctx(), req).await.unwrap();
    for i in 0..2 {
        let r = t
            .publish(
                &SecEvent::session_revoked(None),
                &SubjectId::opaque(format!("u{i}")),
                None,
            )
            .await
            .unwrap();
        assert_eq!(r.retained.len(), 1);
    }
    drop(t);

    let up = std::sync::Arc::new(SwitchPusher::default());
    up.up.store(true, std::sync::atomic::Ordering::SeqCst);
    let t = engine(&path).with_pusher(up.clone());
    let r = t.retry_retained().await.unwrap();
    assert_eq!(r.pushed.len(), 2);
    assert_eq!(*up.sent.lock().unwrap(), 2);
    drop(t);
    // Delivered SETs are gone from the file too.
    let t = engine(&path).with_pusher(up.clone());
    assert!(t.retry_retained().await.unwrap().pushed.is_empty());
}

/// Push transport whose pushes never finish.
struct HangingPusher;

impl ssf_kit::transmitter::SetPusher for HangingPusher {
    fn push<'a>(
        &'a self,
        _endpoint: &'a str,
        _authorization: Option<&'a str>,
        _set: &'a str,
    ) -> ssf_kit::transmitter::BoxFuture<'a, Result<(), ssf_kit::delivery::PushError>> {
        Box::pin(std::future::pending())
    }
}

fn push_stream_req() -> StreamConfigRequest {
    StreamConfigRequest {
        delivery: Some(ssf_kit::stream::Delivery::push(
            "https://rp.example.com/events",
            None,
        )),
        events_requested: Some(vec![uri::SESSION_REVOKED.into()]),
        ..Default::default()
    }
}

async fn hold_n(store: &FileStore, stream_id: &str, n: usize) -> Vec<String> {
    let mut jtis = Vec::new();
    for i in 0..n {
        let jti = format!("j{i}");
        store
            .hold(
                stream_id,
                QueuedSet {
                    jti: jti.clone(),
                    token: format!("tok-{i}"),
                    delivered_at: None,
                },
            )
            .await
            .unwrap();
        jtis.push(jti);
    }
    jtis
}

/// Regression (0.3.1): retry_stream took the held queue (committing it empty to disk) before
/// pushing, so a cancelled retry or a crash during a push lost every kept SET.
#[tokio::test]
async fn kept_sets_survive_a_cancelled_retry_and_restart() {
    let dir = TempDir::new("cancelled-retry");
    let path = dir.path();
    let t = engine(&path).with_pusher(std::sync::Arc::new(HangingPusher));
    let c = t.create_stream(&ctx(), push_stream_req()).await.unwrap();
    let jtis = hold_n(t.store(), &c.stream_id, 3).await;
    let r = tokio::time::timeout(std::time::Duration::from_millis(300), t.retry_retained()).await;
    assert!(r.is_err(), "the retry is cancelled while a push is in flight");
    drop(t);
    let store = FileStore::open(&path).unwrap();
    let kept: Vec<String> = store
        .peek_held(&c.stream_id)
        .await
        .unwrap()
        .into_iter()
        .map(|s| s.jti)
        .collect();
    assert_eq!(kept, jtis, "all kept SETs are still on disk, in order");
}

/// Regression (0.3.1): every SET written back after a failed retry was a full rewrite of the
/// file (quadratic cost). A pass that fails at once must not write the file at all, and a
/// successful pass removes delivered SETs in batches.
#[tokio::test]
async fn failed_retry_pass_does_not_rewrite_the_store() {
    let dir = TempDir::new("retry-cost");
    let path = dir.path();
    let pusher = std::sync::Arc::new(SwitchPusher::default());
    let t = engine(&path).with_pusher(pusher.clone());
    let c = t.create_stream(&ctx(), push_stream_req()).await.unwrap();
    hold_n(t.store(), &c.stream_id, 300).await;
    let before = std::fs::read(&path).unwrap();
    let start = std::time::Instant::now();
    let r = t.retry_retained().await.unwrap();
    assert_eq!((r.failed.len(), r.retained.len(), r.pushed.len()), (1, 1, 0));
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
    assert_eq!(std::fs::read(&path).unwrap(), before, "nothing was written");
    assert_eq!(t.store().held_len(&c.stream_id).await.unwrap(), 300);

    pusher.up.store(true, std::sync::atomic::Ordering::SeqCst);
    let r = t.retry_retained().await.unwrap();
    assert_eq!(r.pushed.len(), 300);
    drop(t);
    assert_eq!(
        FileStore::open(&path)
            .unwrap()
            .held_len(&c.stream_id)
            .await
            .unwrap(),
        0,
        "delivered SETs are removed from the file"
    );
}

/// Enabling a paused poll stream moves its held SETs to the poll queue in one change, and they
/// survive a restart.
#[tokio::test]
async fn re_enabled_poll_stream_moves_held_sets_to_the_queue() {
    let dir = TempDir::new("release-held");
    let path = dir.path();
    let t = engine(&path);
    let c = t
        .create_stream(&ctx(), StreamConfigRequest::default())
        .await
        .unwrap();
    let jtis = hold_n(t.store(), &c.stream_id, 3).await;
    let status = |s| ssf_kit::stream::StreamStatus {
        stream_id: c.stream_id.clone(),
        status: s,
        reason: None,
    };
    t.update_status(&ctx(), status(ssf_kit::event::StreamState::Enabled))
        .await
        .unwrap();
    drop(t);
    let t = engine(&path);
    assert_eq!(t.store().held_len(&c.stream_id).await.unwrap(), 0);
    let r = t
        .poll(
            &ctx(),
            &c.stream_id,
            PollRequest {
                return_immediately: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let got: Vec<String> = r.sets.keys().cloned().collect();
    assert_eq!(got, jtis);
}
