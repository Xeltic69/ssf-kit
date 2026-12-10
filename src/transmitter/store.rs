//! Storage abstraction for the transmitter engine, with an in-memory implementation.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::event::StreamState;
use crate::stream::StreamConfiguration;
use crate::subject::SubjectId;

/// Persistent state of one stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamRecord {
    pub config: StreamConfiguration,
    /// Receiver that owns the stream (from [`super::ReceiverContext::receiver_id`]).
    pub owner: String,
    pub status: StreamState,
    pub reason: Option<String>,
    /// Subjects added via the Add Subject endpoint.
    pub subjects: Vec<SubjectId>,
    /// Subjects removed via the Remove Subject endpoint (relevant with `default_subjects: ALL`).
    pub removed: Vec<SubjectId>,
    /// UNIX time of the last verification request.
    pub last_verification: Option<i64>,
    /// UNIX time of the last eligible receiver activity (SSF 1.0 8.1.1 `inactivity_timeout`).
    pub last_activity: i64,
}

/// A signed SET waiting for poll delivery or held while a stream is paused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueuedSet {
    pub jti: String,
    pub token: String,
    /// When the SET was last returned by a poll (None = never).
    pub delivered_at: Option<i64>,
}

/// Storage error.
#[derive(Debug, Clone, thiserror::Error)]
#[error("storage error: {0}")]
pub struct StoreError(pub String);

/// Storage used by [`super::Transmitter`]. Implement this for a database to
/// persist streams and queued SETs; [`MemoryStore`] is the reference implementation.
pub trait StreamStore: Send + Sync + 'static {
    /// Insert a new stream.
    fn insert(&self, rec: StreamRecord) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Load a stream.
    fn get(&self, stream_id: &str) -> impl Future<Output = Result<Option<StreamRecord>, StoreError>> + Send;
    /// List streams, optionally only those owned by `owner`.
    fn list(&self, owner: Option<&str>)
    -> impl Future<Output = Result<Vec<StreamRecord>, StoreError>> + Send;
    /// Replace a stored stream.
    fn update(&self, rec: StreamRecord) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Delete a stream and its queues. Returns whether it existed.
    fn delete(&self, stream_id: &str) -> impl Future<Output = Result<bool, StoreError>> + Send;
    /// Append a SET to the poll queue.
    fn enqueue(&self, stream_id: &str, set: QueuedSet)
    -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Return up to `max` SETs that were never delivered or whose last delivery is
    /// older than `redeliver_before`, marking them delivered at `now`. The boolean
    /// says whether more eligible SETs remain.
    fn fetch(
        &self,
        stream_id: &str,
        max: Option<usize>,
        now: i64,
        redeliver_before: i64,
    ) -> impl Future<Output = Result<(Vec<QueuedSet>, bool), StoreError>> + Send;
    /// Remove acknowledged (or rejected) SETs from the poll queue.
    fn ack(&self, stream_id: &str, jtis: &[String]) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Hold a SET while the stream is paused.
    fn hold(&self, stream_id: &str, set: QueuedSet) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Take all held SETs (in order), leaving none held.
    fn take_held(&self, stream_id: &str) -> impl Future<Output = Result<Vec<QueuedSet>, StoreError>> + Send;
}

/// In-memory [`StreamStore`]. Data is lost on restart.
#[derive(Debug, Default)]
pub struct MemoryStore {
    streams: Mutex<HashMap<String, StreamRecord>>,
    queues: Mutex<HashMap<String, VecDeque<QueuedSet>>>,
    held: Mutex<HashMap<String, Vec<QueuedSet>>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn snapshot(&self) -> Result<Snapshot, StoreError> {
        let mut streams: Vec<StreamRecord> = lock(&self.streams)?.values().cloned().collect();
        streams.sort_by(|a, b| a.config.stream_id.cmp(&b.config.stream_id));
        let queues = lock(&self.queues)?
            .iter()
            .filter(|(_, q)| !q.is_empty())
            .map(|(k, q)| (k.clone(), q.iter().cloned().collect()))
            .collect();
        let held = lock(&self.held)?
            .iter()
            .filter(|(_, q)| !q.is_empty())
            .map(|(k, q)| (k.clone(), q.clone()))
            .collect();
        Ok(Snapshot {
            version: SNAPSHOT_VERSION,
            streams,
            queues,
            held,
        })
    }

    fn from_snapshot(snap: Snapshot) -> Result<Self, StoreError> {
        if snap.version != SNAPSHOT_VERSION {
            return Err(StoreError(format!(
                "unsupported store file version {} (expected {SNAPSHOT_VERSION})",
                snap.version
            )));
        }
        let store = Self::new();
        *lock(&store.streams)? = snap
            .streams
            .into_iter()
            .map(|r| (r.config.stream_id.clone(), r))
            .collect();
        *lock(&store.queues)? = snap.queues.into_iter().map(|(k, q)| (k, q.into())).collect();
        *lock(&store.held)? = snap.held;
        Ok(store)
    }
}

const SNAPSHOT_VERSION: u32 = 1;

/// On-disk representation used by [`FileStore`].
#[derive(Debug, Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    streams: Vec<StreamRecord>,
    #[serde(default)]
    queues: HashMap<String, Vec<QueuedSet>>,
    #[serde(default)]
    held: HashMap<String, Vec<QueuedSet>>,
}

/// File-backed [`StreamStore`]: streams, poll queues and held SETs survive restarts.
///
/// The whole state is kept in memory (a [`MemoryStore`]) and written to one JSON file after
/// every change: the data is serialised to `<path>.tmp`, flushed to disk and then renamed over
/// the target, so a crash leaves either the old or the new file, never a torn one. Intended for
/// single-process deployments with modest numbers of streams and queued SETs; for anything else
/// implement [`StreamStore`] for a database. File I/O is blocking and short; it runs inside the
/// async methods while holding a lock. If a write fails the error is returned to the caller, but
/// the in-memory state already contains the change (the next successful write persists it).
///
/// The file contains queued signed SETs, so give it restrictive permissions.
#[derive(Debug)]
pub struct FileStore {
    path: PathBuf,
    inner: MemoryStore,
    write_lock: Mutex<()>,
}

impl FileStore {
    /// Open the store at `path`, loading existing data, or start empty if the file does not exist
    /// (the file is created on the first change). A file that cannot be parsed is an error and is
    /// never overwritten.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let inner = match std::fs::read(&path) {
            Ok(bytes) => {
                let snap: Snapshot = serde_json::from_slice(&bytes)
                    .map_err(|e| StoreError(format!("cannot parse {}: {e}", path.display())))?;
                MemoryStore::from_snapshot(snap)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => MemoryStore::new(),
            Err(e) => return Err(StoreError(format!("cannot read {}: {e}", path.display()))),
        };
        Ok(Self {
            path,
            inner,
            write_lock: Mutex::new(()),
        })
    }

    /// Path of the backing file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist(&self) -> Result<(), StoreError> {
        use std::io::Write;
        let _guard = lock(&self.write_lock)?;
        let bytes = serde_json::to_vec_pretty(&self.inner.snapshot()?)
            .map_err(|e| StoreError(format!("cannot serialise store: {e}")))?;
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".tmp");
        let tmp = PathBuf::from(tmp);
        let io = |what: &str, e: std::io::Error| StoreError(format!("{what} {}: {e}", self.path.display()));
        let mut f = std::fs::File::create(&tmp).map_err(|e| io("cannot write", e))?;
        f.write_all(&bytes).map_err(|e| io("cannot write", e))?;
        f.sync_all().map_err(|e| io("cannot sync", e))?;
        drop(f);
        std::fs::rename(&tmp, &self.path).map_err(|e| io("cannot replace", e))
    }
}

impl StreamStore for FileStore {
    async fn insert(&self, rec: StreamRecord) -> Result<(), StoreError> {
        self.inner.insert(rec).await?;
        self.persist()
    }

    async fn get(&self, stream_id: &str) -> Result<Option<StreamRecord>, StoreError> {
        self.inner.get(stream_id).await
    }

    async fn list(&self, owner: Option<&str>) -> Result<Vec<StreamRecord>, StoreError> {
        self.inner.list(owner).await
    }

    async fn update(&self, rec: StreamRecord) -> Result<(), StoreError> {
        self.inner.update(rec).await?;
        self.persist()
    }

    async fn delete(&self, stream_id: &str) -> Result<bool, StoreError> {
        let existed = self.inner.delete(stream_id).await?;
        if existed {
            self.persist()?;
        }
        Ok(existed)
    }

    async fn enqueue(&self, stream_id: &str, set: QueuedSet) -> Result<(), StoreError> {
        self.inner.enqueue(stream_id, set).await?;
        self.persist()
    }

    async fn fetch(
        &self,
        stream_id: &str,
        max: Option<usize>,
        now: i64,
        redeliver_before: i64,
    ) -> Result<(Vec<QueuedSet>, bool), StoreError> {
        let out = self.inner.fetch(stream_id, max, now, redeliver_before).await?;
        if !out.0.is_empty() {
            self.persist()?;
        }
        Ok(out)
    }

    async fn ack(&self, stream_id: &str, jtis: &[String]) -> Result<(), StoreError> {
        self.inner.ack(stream_id, jtis).await?;
        self.persist()
    }

    async fn hold(&self, stream_id: &str, set: QueuedSet) -> Result<(), StoreError> {
        self.inner.hold(stream_id, set).await?;
        self.persist()
    }

    async fn take_held(&self, stream_id: &str) -> Result<Vec<QueuedSet>, StoreError> {
        let held = self.inner.take_held(stream_id).await?;
        if !held.is_empty() {
            self.persist()?;
        }
        Ok(held)
    }
}

fn lock<T>(m: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, StoreError> {
    m.lock().map_err(|_| StoreError("lock poisoned".into()))
}

impl StreamStore for MemoryStore {
    async fn insert(&self, rec: StreamRecord) -> Result<(), StoreError> {
        let mut s = lock(&self.streams)?;
        if s.contains_key(&rec.config.stream_id) {
            return Err(StoreError("duplicate stream_id".into()));
        }
        s.insert(rec.config.stream_id.clone(), rec);
        Ok(())
    }

    async fn get(&self, stream_id: &str) -> Result<Option<StreamRecord>, StoreError> {
        Ok(lock(&self.streams)?.get(stream_id).cloned())
    }

    async fn list(&self, owner: Option<&str>) -> Result<Vec<StreamRecord>, StoreError> {
        let mut v: Vec<StreamRecord> = lock(&self.streams)?
            .values()
            .filter(|r| owner.is_none_or(|o| r.owner == o))
            .cloned()
            .collect();
        v.sort_by(|a, b| a.config.stream_id.cmp(&b.config.stream_id));
        Ok(v)
    }

    async fn update(&self, rec: StreamRecord) -> Result<(), StoreError> {
        let mut s = lock(&self.streams)?;
        match s.get_mut(&rec.config.stream_id) {
            Some(slot) => {
                *slot = rec;
                Ok(())
            }
            None => Err(StoreError("unknown stream".into())),
        }
    }

    async fn delete(&self, stream_id: &str) -> Result<bool, StoreError> {
        lock(&self.queues)?.remove(stream_id);
        lock(&self.held)?.remove(stream_id);
        Ok(lock(&self.streams)?.remove(stream_id).is_some())
    }

    async fn enqueue(&self, stream_id: &str, set: QueuedSet) -> Result<(), StoreError> {
        lock(&self.queues)?
            .entry(stream_id.to_string())
            .or_default()
            .push_back(set);
        Ok(())
    }

    async fn fetch(
        &self,
        stream_id: &str,
        max: Option<usize>,
        now: i64,
        redeliver_before: i64,
    ) -> Result<(Vec<QueuedSet>, bool), StoreError> {
        let mut q = lock(&self.queues)?;
        let Some(queue) = q.get_mut(stream_id) else {
            return Ok((Vec::new(), false));
        };
        let limit = max.unwrap_or(usize::MAX);
        let mut out = Vec::new();
        let mut more = false;
        for item in queue.iter_mut() {
            let eligible = item.delivered_at.is_none_or(|t| t <= redeliver_before);
            if !eligible {
                continue;
            }
            if out.len() >= limit {
                more = true;
                break;
            }
            item.delivered_at = Some(now);
            out.push(item.clone());
        }
        Ok((out, more))
    }

    async fn ack(&self, stream_id: &str, jtis: &[String]) -> Result<(), StoreError> {
        if let Some(queue) = lock(&self.queues)?.get_mut(stream_id) {
            queue.retain(|s| !jtis.contains(&s.jti));
        }
        Ok(())
    }

    async fn hold(&self, stream_id: &str, set: QueuedSet) -> Result<(), StoreError> {
        lock(&self.held)?
            .entry(stream_id.to_string())
            .or_default()
            .push(set);
        Ok(())
    }

    async fn take_held(&self, stream_id: &str) -> Result<Vec<QueuedSet>, StoreError> {
        Ok(lock(&self.held)?.remove(stream_id).unwrap_or_default())
    }
}
