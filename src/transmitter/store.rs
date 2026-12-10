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

    /// Return the held SETs (in order) without removing them. Used by retries, which remove a
    /// SET only after it was delivered or finally rejected, so that a crash or a cancelled retry
    /// never loses kept SETs.
    ///
    /// The default implementation takes the SETs and holds them again, which is correct but
    /// neither atomic nor cheap; stores should override it (both built-in stores do).
    fn peek_held(&self, stream_id: &str) -> impl Future<Output = Result<Vec<QueuedSet>, StoreError>> + Send {
        async move {
            let held = self.take_held(stream_id).await?;
            for set in &held {
                self.hold(stream_id, set.clone()).await?;
            }
            Ok(held)
        }
    }

    /// Number of held SETs. The default implementation counts [`Self::peek_held`].
    fn held_len(&self, stream_id: &str) -> impl Future<Output = Result<usize, StoreError>> + Send {
        async move { Ok(self.peek_held(stream_id).await?.len()) }
    }

    /// Remove the held SETs with the given `jti`s (delivered or rejected), keeping the order of
    /// the rest, in one change.
    ///
    /// The default implementation takes all held SETs and holds the others again; stores
    /// should override it with a single atomic change (both built-in stores do).
    fn remove_held(
        &self,
        stream_id: &str,
        jtis: &[String],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async move {
            for set in self.take_held(stream_id).await? {
                if !jtis.contains(&set.jti) {
                    self.hold(stream_id, set).await?;
                }
            }
            Ok(())
        }
    }

    /// Move all held SETs (in order) to the end of the poll queue, used when a paused poll stream
    /// is enabled again. Returns the `jti`s that were moved.
    ///
    /// The default implementation enqueues them one by one before removing them from the held
    /// queue (a crash in between leaves duplicates rather than losing SETs); stores should
    /// override it with a single atomic change (both built-in stores do).
    fn release_held(&self, stream_id: &str) -> impl Future<Output = Result<Vec<String>, StoreError>> + Send {
        async move {
            let held = self.peek_held(stream_id).await?;
            let jtis: Vec<String> = held.iter().map(|s| s.jti.clone()).collect();
            for set in held {
                self.enqueue(stream_id, set).await?;
            }
            self.remove_held(stream_id, &jtis).await?;
            Ok(jtis)
        }
    }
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
        let store = Self::new();
        store.restore(snap)?;
        Ok(store)
    }

    /// Replace the whole state with `snap` (used to roll back a change that could not be persisted).
    fn restore(&self, snap: Snapshot) -> Result<(), StoreError> {
        if snap.version != SNAPSHOT_VERSION {
            return Err(StoreError(format!(
                "unsupported store file version {} (expected {SNAPSHOT_VERSION})",
                snap.version
            )));
        }
        *lock(&self.streams)? = snap
            .streams
            .into_iter()
            .map(|r| (r.config.stream_id.clone(), r))
            .collect();
        *lock(&self.queues)? = snap.queues.into_iter().map(|(k, q)| (k, q.into())).collect();
        *lock(&self.held)? = snap.held;
        Ok(())
    }

    /// Delete a stream and its queues. Returns `(stream_existed, anything_removed)`.
    fn delete_all(&self, stream_id: &str) -> Result<(bool, bool), StoreError> {
        let had_queue = lock(&self.queues)?.remove(stream_id).is_some();
        let had_held = lock(&self.held)?.remove(stream_id).is_some();
        let existed = lock(&self.streams)?.remove(stream_id).is_some();
        Ok((existed, existed || had_queue || had_held))
    }
}

const SNAPSHOT_VERSION: u32 = 1;

/// On-disk representation used by [`FileStore`].
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
/// every change: the data is serialised to a uniquely named temporary file next to the target,
/// flushed to disk, renamed over the target and (on Unix) the directory is flushed too, so a
/// crash leaves either the old or the new file, never a torn one. Intended for single-process
/// deployments with modest numbers of streams and queued SETs; for anything else implement
/// [`StreamStore`] for a database. Do not point two processes at the same file: the last writer
/// wins and changes of the other process are lost. File I/O is blocking and short.
///
/// Mutations are serialised by a lock, so the snapshot that is written is always consistent. If a
/// write fails, the error is returned to the caller and the in-memory state is rolled back to what
/// it was before the call, so a later successful write never persists a change the caller was
/// told had failed.
///
/// **The file contains secrets**: queued signed SETs and the stream configurations, including the
/// push `authorization_header` the receiver supplied. On Unix it is created with mode `0600`;
/// on other platforms restrict access to it yourself (for example through the directory ACL).
#[derive(Debug)]
pub struct FileStore {
    path: PathBuf,
    inner: MemoryStore,
    write_lock: tokio::sync::Mutex<()>,
}

impl FileStore {
    /// Open the store at `path`, loading existing data, or start empty if the file does not exist
    /// (the file is created on the first change). The parent directory must exist. A file that
    /// cannot be parsed, has an unsupported `version` or has unknown fields is an error and is
    /// never overwritten.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let inner = match std::fs::read(&path) {
            Ok(bytes) => {
                let value: serde_json::Value = serde_json::from_slice(&bytes)
                    .map_err(|e| StoreError(format!("cannot parse {}: {e}", path.display())))?;
                // Check the version first: a future format may have a different shape.
                match value.get("version").and_then(|v| v.as_u64()) {
                    Some(v) if v == u64::from(SNAPSHOT_VERSION) => {}
                    Some(v) => {
                        return Err(StoreError(format!(
                            "unsupported store file version {v} in {} (expected {SNAPSHOT_VERSION})",
                            path.display()
                        )));
                    }
                    None => {
                        return Err(StoreError(format!(
                            "cannot parse {}: missing numeric \"version\"",
                            path.display()
                        )));
                    }
                }
                let snap: Snapshot = serde_json::from_value(value)
                    .map_err(|e| StoreError(format!("cannot parse {}: {e}", path.display())))?;
                MemoryStore::from_snapshot(snap)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let dir = parent_dir(&path);
                if !dir.is_dir() {
                    return Err(StoreError(format!(
                        "cannot use {}: directory {} does not exist",
                        path.display(),
                        dir.display()
                    )));
                }
                MemoryStore::new()
            }
            Err(e) => return Err(StoreError(format!("cannot read {}: {e}", path.display()))),
        };
        Ok(Self {
            path,
            inner,
            write_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// Path of the backing file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write the current state; on failure restore `before` so memory matches the disk again.
    fn commit(&self, before: Snapshot) -> Result<(), StoreError> {
        match self.persist() {
            Ok(()) => Ok(()),
            Err(e) => {
                self.inner.restore(before)?;
                Err(e)
            }
        }
    }

    fn persist(&self) -> Result<(), StoreError> {
        use std::io::Write;
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let bytes = serde_json::to_vec_pretty(&self.inner.snapshot()?)
            .map_err(|e| StoreError(format!("cannot serialise store: {e}")))?;
        let mut tmp = self.path.clone().into_os_string();
        tmp.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = PathBuf::from(tmp);
        let io = |what: &str, e: std::io::Error| StoreError(format!("{what} {}: {e}", self.path.display()));
        let result = (|| {
            let mut f = create_private(&tmp).map_err(|e| io("cannot write", e))?;
            f.write_all(&bytes).map_err(|e| io("cannot write", e))?;
            f.sync_all().map_err(|e| io("cannot sync", e))?;
            drop(f);
            std::fs::rename(&tmp, &self.path).map_err(|e| io("cannot replace", e))
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return result;
        }
        // Make the rename itself durable (directories cannot be opened for syncing on Windows).
        #[cfg(unix)]
        if let Ok(dir) = std::fs::File::open(parent_dir(&self.path)) {
            dir.sync_all().map_err(|e| io("cannot sync directory of", e))?;
        }
        Ok(())
    }
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Create (truncate) a file readable and writable by the owner only on Unix.
fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

impl StreamStore for FileStore {
    async fn insert(&self, rec: StreamRecord) -> Result<(), StoreError> {
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        self.inner.insert(rec).await?;
        self.commit(before)
    }

    async fn get(&self, stream_id: &str) -> Result<Option<StreamRecord>, StoreError> {
        self.inner.get(stream_id).await
    }

    async fn list(&self, owner: Option<&str>) -> Result<Vec<StreamRecord>, StoreError> {
        self.inner.list(owner).await
    }

    async fn update(&self, rec: StreamRecord) -> Result<(), StoreError> {
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        self.inner.update(rec).await?;
        self.commit(before)
    }

    async fn delete(&self, stream_id: &str) -> Result<bool, StoreError> {
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        let (existed, changed) = self.inner.delete_all(stream_id)?;
        if changed {
            self.commit(before)?;
        }
        Ok(existed)
    }

    async fn enqueue(&self, stream_id: &str, set: QueuedSet) -> Result<(), StoreError> {
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        self.inner.enqueue(stream_id, set).await?;
        self.commit(before)
    }

    async fn fetch(
        &self,
        stream_id: &str,
        max: Option<usize>,
        now: i64,
        redeliver_before: i64,
    ) -> Result<(Vec<QueuedSet>, bool), StoreError> {
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        let out = self.inner.fetch(stream_id, max, now, redeliver_before).await?;
        if !out.0.is_empty() {
            self.commit(before)?;
        }
        Ok(out)
    }

    async fn ack(&self, stream_id: &str, jtis: &[String]) -> Result<(), StoreError> {
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        self.inner.ack(stream_id, jtis).await?;
        self.commit(before)
    }

    async fn hold(&self, stream_id: &str, set: QueuedSet) -> Result<(), StoreError> {
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        self.inner.hold(stream_id, set).await?;
        self.commit(before)
    }

    async fn take_held(&self, stream_id: &str) -> Result<Vec<QueuedSet>, StoreError> {
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        let held = self.inner.take_held(stream_id).await?;
        if !held.is_empty() {
            self.commit(before)?;
        }
        Ok(held)
    }

    async fn peek_held(&self, stream_id: &str) -> Result<Vec<QueuedSet>, StoreError> {
        self.inner.peek_held(stream_id).await
    }

    async fn held_len(&self, stream_id: &str) -> Result<usize, StoreError> {
        self.inner.held_len(stream_id).await
    }

    async fn remove_held(&self, stream_id: &str, jtis: &[String]) -> Result<(), StoreError> {
        if jtis.is_empty() {
            return Ok(());
        }
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        let before_len = self.inner.held_len(stream_id).await?;
        self.inner.remove_held(stream_id, jtis).await?;
        if self.inner.held_len(stream_id).await? != before_len {
            self.commit(before)?;
        }
        Ok(())
    }

    async fn release_held(&self, stream_id: &str) -> Result<Vec<String>, StoreError> {
        let _guard = self.write_lock.lock().await;
        let before = self.inner.snapshot()?;
        let moved = self.inner.release_held(stream_id).await?;
        if !moved.is_empty() {
            self.commit(before)?;
        }
        Ok(moved)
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
        Ok(self.delete_all(stream_id)?.0)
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

    async fn peek_held(&self, stream_id: &str) -> Result<Vec<QueuedSet>, StoreError> {
        Ok(lock(&self.held)?.get(stream_id).cloned().unwrap_or_default())
    }

    async fn held_len(&self, stream_id: &str) -> Result<usize, StoreError> {
        Ok(lock(&self.held)?.get(stream_id).map_or(0, Vec::len))
    }

    async fn remove_held(&self, stream_id: &str, jtis: &[String]) -> Result<(), StoreError> {
        let mut held = lock(&self.held)?;
        if let Some(q) = held.get_mut(stream_id) {
            let remove: std::collections::HashSet<&str> = jtis.iter().map(String::as_str).collect();
            q.retain(|s| !remove.contains(s.jti.as_str()));
            if q.is_empty() {
                held.remove(stream_id);
            }
        }
        Ok(())
    }

    async fn release_held(&self, stream_id: &str) -> Result<Vec<String>, StoreError> {
        let held = lock(&self.held)?.remove(stream_id).unwrap_or_default();
        let jtis = held.iter().map(|s| s.jti.clone()).collect();
        if !held.is_empty() {
            lock(&self.queues)?
                .entry(stream_id.to_string())
                .or_default()
                .extend(held);
        }
        Ok(jtis)
    }
}
