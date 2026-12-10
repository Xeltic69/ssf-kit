//! `FileStore` persistence: streams, poll queues and held SETs survive a restart.

use ssf_kit::config::DefaultSubjects;
use ssf_kit::event::{SecEvent, uri};
use ssf_kit::set::SetSigner;
use ssf_kit::stream::StreamConfigRequest;
use ssf_kit::subject::SubjectId;
use ssf_kit::transmitter::{
    FileStore, MemoryStore, ReceiverContext, StreamStore, Transmitter, TransmitterOptions,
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

fn temp_path(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("ssf-kit-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("store.json")
}

#[tokio::test]
async fn streams_and_queued_sets_survive_restart() {
    let path = temp_path("restart");
    let _ = std::fs::remove_file(&path);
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
    assert!(!path.with_extension("json.tmp").exists());
}

#[tokio::test]
async fn corrupt_or_unknown_version_file_is_an_error_and_not_overwritten() {
    let path = temp_path("corrupt");
    std::fs::write(&path, b"{ not json").unwrap();
    assert!(FileStore::open(&path).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"{ not json");
    std::fs::write(&path, br#"{"version":99,"streams":[]}"#).unwrap();
    assert!(FileStore::open(&path).unwrap_err().0.contains("version"));
}

#[tokio::test]
async fn missing_file_starts_empty_and_matches_memory_store_behaviour() {
    let path = temp_path("empty");
    let _ = std::fs::remove_file(&path);
    let file = FileStore::open(&path).unwrap();
    let mem = MemoryStore::new();
    assert_eq!(file.list(None).await.unwrap(), mem.list(None).await.unwrap());
    assert!(!path.exists(), "no file is written before the first change");
    assert!(!file.delete("nope").await.unwrap());
    assert!(!path.exists());
}
