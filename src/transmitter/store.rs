//! Storage abstraction for the transmitter engine, with an in-memory implementation.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::Mutex;

use crate::event::StreamState;
use crate::stream::StreamConfiguration;
use crate::subject::SubjectId;

/// Persistent state of one stream.
#[derive(Debug, Clone, PartialEq)]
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
