//! Transmitter engine: stream management (SSF 1.0 Section 8), event routing by
//! subject and `events_delivered`, verification and stream-updated events, push
//! dispatch and poll queues.
//!
//! The engine is framework-agnostic; the `axum` feature wraps it in HTTP routes.

pub mod store;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use jsonwebtoken::jwk::JwkSet;
use tokio::sync::Notify;

pub use store::{FileStore, MemoryStore, QueuedSet, StoreError, StreamRecord, StreamStore};

use crate::config::{
    AuthorizationScheme, DELIVERY_POLL, DELIVERY_PUSH, DefaultSubjects, TransmitterConfiguration,
};
use crate::delivery::{EndpointPolicy, PollRequest, PollResponse, PushError, SetErrorResponse};
use crate::event::{SecEvent, StreamState, StreamStateField, StreamUpdated, Verification};
use crate::set::{Audience, SetBuilder, SetError, SetSigner, now};
use crate::stream::{
    AddSubjectRequest, Delivery, RemoveSubjectRequest, StreamConfigRequest, StreamConfiguration,
    StreamStatus, VerificationRequest,
};
use crate::subject::SubjectId;

/// A boxed, sendable future (used to keep [`SetPusher`] object-safe).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Push transport used by the engine. Implemented by
/// [`crate::delivery::push::PushClient`] (feature `client`).
pub trait SetPusher: Send + Sync {
    fn push<'a>(
        &'a self,
        endpoint: &'a str,
        authorization: Option<&'a str>,
        set: &'a str,
    ) -> BoxFuture<'a, Result<(), PushError>>;
}

/// The authenticated receiver making a management or poll request. How it is
/// derived from credentials is up to the integrator (SSF 1.0 Section 8: the
/// authorization MUST associate a receiver with stream IDs and `aud` values).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiverContext {
    /// Stable receiver identifier; streams are owned by it.
    pub receiver_id: String,
    /// `aud` value(s) used for this receiver's streams and SETs.
    pub audience: Audience,
}

/// Maps an `Authorization` header to a receiver.
pub trait Authenticator: Send + Sync {
    fn authenticate(&self, authorization: Option<&str>) -> Option<ReceiverContext>;
}

/// Static bearer-token authenticator (for tests, examples and simple deployments).
#[derive(Debug, Clone, Default)]
pub struct StaticBearerAuth {
    tokens: HashMap<String, ReceiverContext>,
}

impl StaticBearerAuth {
    pub fn new() -> Self {
        Self::default()
    }

    /// Accept `Authorization: Bearer <token>` as `ctx`.
    pub fn with_token(mut self, token: impl Into<String>, ctx: ReceiverContext) -> Self {
        self.tokens.insert(token.into(), ctx);
        self
    }
}

impl Authenticator for StaticBearerAuth {
    fn authenticate(&self, authorization: Option<&str>) -> Option<ReceiverContext> {
        let a = authorization?;
        let (scheme, token) = a.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return None;
        }
        self.tokens.get(token.trim()).cloned()
    }
}

/// An error answered with an HTTP status code (SSF 1.0 Tables 1-10).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{status}: {message}")]
pub struct ApiError {
    pub status: u16,
    pub message: String,
}

impl ApiError {
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        ApiError {
            status,
            message: message.into(),
        }
    }
    fn bad_request(m: impl Into<String>) -> Self {
        Self::new(400, m)
    }
    fn not_found() -> Self {
        Self::new(404, "no stream with this stream_id for this receiver")
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        ApiError::new(500, e.to_string())
    }
}

impl From<SetError> for ApiError {
    fn from(e: SetError) -> Self {
        ApiError::new(500, e.to_string())
    }
}

/// Relative endpoint paths served by the transmitter.
#[derive(Debug, Clone)]
pub struct EndpointPaths {
    pub jwks: String,
    pub configuration: String,
    pub status: String,
    pub add_subject: String,
    pub remove_subject: String,
    pub verification: String,
    /// Poll endpoint prefix; the stream ID is appended as a path segment.
    pub poll: String,
}

impl Default for EndpointPaths {
    fn default() -> Self {
        EndpointPaths {
            jwks: "/jwks.json".into(),
            configuration: "/ssf/stream".into(),
            status: "/ssf/status".into(),
            add_subject: "/ssf/subjects:add".into(),
            remove_subject: "/ssf/subjects:remove".into(),
            verification: "/ssf/verify".into(),
            poll: "/ssf/poll".into(),
        }
    }
}

/// Transmitter settings.
#[derive(Debug, Clone)]
pub struct TransmitterOptions {
    /// Issuer identifier (`iss`), e.g. `https://tr.example.com`.
    pub issuer: String,
    /// Base URL for endpoint URLs (defaults to the issuer).
    pub base_url: String,
    pub paths: EndpointPaths,
    /// Event types this transmitter can send.
    pub events_supported: Vec<String>,
    /// Delivery methods (default: push and poll).
    pub delivery_methods: Vec<String>,
    /// Allow more than one stream per receiver (otherwise create answers 409).
    pub allow_multiple_streams: bool,
    /// Behaviour of new streams (SSF 1.0 7.1 `default_subjects`).
    pub default_subjects: DefaultSubjects,
    /// Minimum seconds between verification requests (answered with 429).
    pub min_verification_interval: Option<u64>,
    /// `inactivity_timeout` in seconds given to new streams (SSF 1.0 8.1.1). Enforced by
    /// [`Transmitter::expire_inactive`], which the application calls periodically. Must be at
    /// least 1 if set: `Some(0)` would expire every stream on the first check and is rejected by
    /// [`TransmitterOptions::validate`] and [`Transmitter::new`].
    pub inactivity_timeout: Option<u64>,
    /// What [`Transmitter::expire_inactive`] does with an inactive stream (default: pause).
    pub inactivity_action: InactivityAction,
    pub critical_subject_members: Option<Vec<String>>,
    pub authorization_schemes: Option<Vec<AuthorizationScheme>>,
    /// How long a poll without `returnImmediately: true` waits for SETs.
    pub long_poll_timeout: Duration,
    /// Unacknowledged SETs are returned again after this many seconds.
    pub redelivery_after_secs: i64,
    /// Which push endpoints receivers may configure (default: https and public
    /// addresses only). Use the same policy for the `PushClient`.
    pub endpoint_policy: EndpointPolicy,
    /// Maximum number of concurrent push deliveries in one `publish` call.
    pub max_concurrent_pushes: usize,
    /// Keep SETs whose push failed with a retryable error (transport error, 5xx, 408, 429,
    /// after the pusher's own retries) in the stream's held queue, so that
    /// [`Transmitter::retry_retained`] or re-enabling the stream delivers them later
    /// (default: true). With a [`FileStore`] they survive restarts. This only decides whether
    /// a *new* failure is kept: SETs already in the held queue stay there until they are
    /// delivered, rejected, or the stream is disabled or deleted, even after this is turned
    /// off. Stream-updated (status) SETs are never retained, because a later status change
    /// supersedes them and replaying them could report a stale status.
    pub retain_failed_pushes: bool,
}

/// What [`Transmitter::expire_inactive`] does with a stream whose `inactivity_timeout`
/// elapsed without eligible receiver activity (SSF 1.0 8.1.1 allows pause, disable or delete).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InactivityAction {
    /// Pause the stream (events are held); the receiver can re-enable it.
    #[default]
    Pause,
    /// Disable the stream (events are dropped).
    Disable,
    /// Delete the stream and its queues. No stream-updated event is sent.
    Delete,
}

/// Outcome of [`Transmitter::expire_inactive`].
#[derive(Debug, Default)]
pub struct InactivityReport {
    /// Streams paused because of inactivity.
    pub paused: Vec<String>,
    /// Streams disabled because of inactivity.
    pub disabled: Vec<String>,
    /// Streams deleted because of inactivity.
    pub deleted: Vec<String>,
    /// Delivery of the stream-updated events sent before pausing/disabling.
    pub events: PublishReport,
}

impl TransmitterOptions {
    /// Defaults: all CAEP/RISC/SSF event types, push+poll, `default_subjects: NONE`.
    pub fn new(issuer: impl Into<String>) -> Self {
        let issuer = issuer.into();
        TransmitterOptions {
            base_url: issuer.trim_end_matches('/').to_string(),
            issuer,
            paths: EndpointPaths::default(),
            events_supported: crate::event::uri::ALL
                .iter()
                .filter(|u| {
                    **u != crate::event::uri::VERIFICATION && **u != crate::event::uri::STREAM_UPDATED
                })
                .map(|s| s.to_string())
                .collect(),
            delivery_methods: vec![DELIVERY_PUSH.into(), DELIVERY_POLL.into()],
            allow_multiple_streams: true,
            default_subjects: DefaultSubjects::None,
            min_verification_interval: Some(60),
            inactivity_timeout: None,
            inactivity_action: InactivityAction::Pause,
            critical_subject_members: None,
            authorization_schemes: None,
            long_poll_timeout: Duration::from_secs(30),
            redelivery_after_secs: 60,
            endpoint_policy: EndpointPolicy::strict(),
            max_concurrent_pushes: 16,
            retain_failed_pushes: true,
        }
    }

    /// Check option values that [`Transmitter::new`] cannot accept. Currently:
    /// `inactivity_timeout` must not be `Some(0)`.
    pub fn validate(&self) -> Result<(), String> {
        if self.inactivity_timeout == Some(0) {
            return Err("inactivity_timeout must be at least 1 second (or None)".into());
        }
        Ok(())
    }
}

/// Outcome of [`Transmitter::publish`].
#[derive(Debug, Default)]
pub struct PublishReport {
    /// (stream_id, jti) pushed successfully.
    pub pushed: Vec<(String, String)>,
    /// (stream_id, jti) queued for polling.
    pub queued: Vec<(String, String)>,
    /// (stream_id, jti) held because the stream is paused.
    pub held: Vec<(String, String)>,
    /// (stream_id, error) push failures.
    pub failed: Vec<(String, PushError)>,
    /// (stream_id, jti) of failed pushes kept for a later retry
    /// (see [`TransmitterOptions::retain_failed_pushes`]); these are also in `failed`.
    pub retained: Vec<(String, String)>,
}

/// The transmitter engine.
pub struct Transmitter<S: StreamStore> {
    opts: TransmitterOptions,
    store: S,
    signer: SetSigner,
    pusher: Option<Arc<dyn SetPusher>>,
    notify: Mutex<HashMap<String, Arc<Notify>>>,
    errors: Mutex<HashMap<String, Vec<(String, SetErrorResponse)>>>,
    /// Streams whose held SETs are being delivered right now (one pass per stream at a time).
    flushing: Mutex<HashSet<String>>,
    /// Maximum number of held SETs per stream (see [`Transmitter::with_max_held`]).
    max_held: Option<usize>,
}

/// Held SETs that were delivered (or finally rejected) are removed from the store in batches of
/// this size, so a retry pass costs O(N / batch) store writes instead of one write per SET.
const REMOVE_BATCH: usize = 64;

/// Marks a stream as being flushed; unmarks it when dropped (also if the pass is cancelled).
struct FlushGuard<'a> {
    set: &'a Mutex<HashSet<String>>,
    id: String,
}

impl Drop for FlushGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.set.lock() {
            s.remove(&self.id);
        }
    }
}

impl<S: StreamStore> std::fmt::Debug for Transmitter<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transmitter")
            .field("issuer", &self.opts.issuer)
            .finish_non_exhaustive()
    }
}

fn intersect(supported: &[String], requested: Option<&Vec<String>>) -> Vec<String> {
    match requested {
        None => Vec::new(),
        Some(r) => supported.iter().filter(|s| r.contains(s)).cloned().collect(),
    }
}

impl<S: StreamStore> Transmitter<S> {
    /// Create an engine. Without a pusher, push streams cannot be served (events
    /// for them are reported as failed); poll streams work regardless.
    ///
    /// # Panics
    ///
    /// If [`TransmitterOptions::validate`] fails (e.g. `inactivity_timeout == Some(0)`).
    pub fn new(opts: TransmitterOptions, store: S, signer: SetSigner) -> Self {
        match Self::try_new(opts, store, signer) {
            Ok(t) => t,
            Err(e) => panic!("invalid TransmitterOptions: {e}"),
        }
    }

    /// Like [`Self::new`], but returns the [`TransmitterOptions::validate`] error instead of
    /// panicking.
    pub fn try_new(opts: TransmitterOptions, store: S, signer: SetSigner) -> Result<Self, String> {
        opts.validate()?;
        Ok(Transmitter {
            opts,
            store,
            signer,
            pusher: None,
            notify: Mutex::new(HashMap::new()),
            errors: Mutex::new(HashMap::new()),
            flushing: Mutex::new(HashSet::new()),
            max_held: None,
        })
    }

    /// Limit the held queue of each stream (SETs held while it is paused plus failed pushes kept
    /// for a retry) to `max` SETs. When a stream's queue is full, a further SET for it is not
    /// held: on a paused stream it is reported as failed (transport error "held queue full"),
    /// and a failed push is reported as failed but not retained. Default: unlimited. The check
    /// is not atomic with the write, so concurrent publishes can exceed `max` slightly.
    pub fn with_max_held(mut self, max: usize) -> Self {
        self.max_held = Some(max);
        self
    }

    /// Set the push transport.
    pub fn with_pusher(mut self, pusher: Arc<dyn SetPusher>) -> Self {
        self.pusher = Some(pusher);
        self
    }

    pub fn options(&self) -> &TransmitterOptions {
        &self.opts
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.opts.base_url, path)
    }

    /// Transmitter Configuration Metadata (SSF 1.0 7.1) for `/.well-known/ssf-configuration`.
    pub fn configuration(&self) -> TransmitterConfiguration {
        let p = &self.opts.paths;
        TransmitterConfiguration {
            spec_version: Some("1_0".into()),
            issuer: self.opts.issuer.clone(),
            jwks_uri: Some(self.url(&p.jwks)),
            delivery_methods_supported: Some(self.opts.delivery_methods.clone()),
            configuration_endpoint: Some(self.url(&p.configuration)),
            status_endpoint: Some(self.url(&p.status)),
            add_subject_endpoint: Some(self.url(&p.add_subject)),
            remove_subject_endpoint: Some(self.url(&p.remove_subject)),
            verification_endpoint: Some(self.url(&p.verification)),
            critical_subject_members: self
                .opts
                .critical_subject_members
                .clone()
                .filter(|v| !v.is_empty()),
            authorization_schemes: self.opts.authorization_schemes.clone().filter(|v| !v.is_empty()),
            default_subjects: Some(self.opts.default_subjects.clone()),
            extra: Default::default(),
        }
    }

    /// Public signing keys for `jwks_uri`.
    pub fn jwks(&self) -> Result<JwkSet, SetError> {
        self.signer.jwks()
    }

    async fn owned(&self, ctx: &ReceiverContext, stream_id: &str) -> Result<StreamRecord, ApiError> {
        match self.store.get(stream_id).await? {
            Some(r) if r.owner == ctx.receiver_id => Ok(r),
            _ => Err(ApiError::not_found()),
        }
    }

    async fn touch(&self, mut rec: StreamRecord) -> Result<StreamRecord, ApiError> {
        rec.last_activity = now();
        self.store.update(rec.clone()).await?;
        Ok(rec)
    }

    fn resolve_delivery(&self, stream_id: &str, d: Option<Delivery>) -> Result<Delivery, ApiError> {
        // SSF 8.1.1.1: without `delivery`, assume poll.
        let mut d = d.unwrap_or_else(Delivery::poll);
        if !self.opts.delivery_methods.contains(&d.method) {
            return Err(ApiError::bad_request(format!(
                "delivery method {} not supported",
                d.method
            )));
        }
        if d.is_push() {
            let ep = d
                .endpoint_url
                .as_deref()
                .ok_or_else(|| ApiError::bad_request("push delivery requires endpoint_url"))?;
            self.opts
                .endpoint_policy
                .check_url(ep)
                .map_err(ApiError::bad_request)?;
        } else if d.is_poll() {
            // The poll endpoint_url is supplied by the transmitter.
            d.endpoint_url = Some(format!("{}/{}", self.url(&self.opts.paths.poll), stream_id));
            d.authorization_header = None;
        }
        Ok(d)
    }

    /// Create a stream (SSF 1.0 8.1.1.1). Returns the configuration for a 201 response.
    pub async fn create_stream(
        &self,
        ctx: &ReceiverContext,
        req: StreamConfigRequest,
    ) -> Result<StreamConfiguration, ApiError> {
        if !self.opts.allow_multiple_streams && !self.store.list(Some(&ctx.receiver_id)).await?.is_empty() {
            return Err(ApiError::new(
                409,
                "transmitter does not support multiple streams per receiver",
            ));
        }
        let stream_id = uuid::Uuid::new_v4().simple().to_string();
        let delivery = self.resolve_delivery(&stream_id, req.delivery)?;
        let config = StreamConfiguration {
            stream_id: stream_id.clone(),
            iss: self.opts.issuer.clone(),
            aud: ctx.audience.clone(),
            events_supported: Some(self.opts.events_supported.clone()),
            events_delivered: intersect(&self.opts.events_supported, req.events_requested.as_ref()),
            events_requested: req.events_requested,
            delivery,
            min_verification_interval: self.opts.min_verification_interval,
            description: req.description,
            inactivity_timeout: self.opts.inactivity_timeout,
            extra: Default::default(),
        };
        self.store
            .insert(StreamRecord {
                config: config.clone(),
                owner: ctx.receiver_id.clone(),
                status: StreamState::Enabled,
                reason: None,
                subjects: Vec::new(),
                removed: Vec::new(),
                last_verification: None,
                last_activity: now(),
            })
            .await?;
        Ok(config)
    }

    /// Read one stream (SSF 1.0 8.1.1.2 with `stream_id`).
    pub async fn get_stream(
        &self,
        ctx: &ReceiverContext,
        stream_id: &str,
    ) -> Result<StreamConfiguration, ApiError> {
        let rec = self.owned(ctx, stream_id).await?;
        Ok(self.touch(rec).await?.config)
    }

    /// List the receiver's streams (SSF 1.0 8.1.1.2 without `stream_id`).
    pub async fn list_streams(&self, ctx: &ReceiverContext) -> Result<Vec<StreamConfiguration>, ApiError> {
        Ok(self
            .store
            .list(Some(&ctx.receiver_id))
            .await?
            .into_iter()
            .map(|r| r.config)
            .collect())
    }

    fn check_transmitter_supplied(
        cur: &StreamConfiguration,
        req: &StreamConfigRequest,
    ) -> Result<(), ApiError> {
        let mismatch = |name: &str| {
            Err(ApiError::bad_request(format!(
                "{name} does not match the transmitter value"
            )))
        };
        if req.iss.as_ref().is_some_and(|v| *v != cur.iss) {
            return mismatch("iss");
        }
        if req.aud.as_ref().is_some_and(|v| *v != cur.aud) {
            return mismatch("aud");
        }
        if req.events_supported.is_some() && req.events_supported != cur.events_supported {
            return mismatch("events_supported");
        }
        if req
            .events_delivered
            .as_ref()
            .is_some_and(|v| *v != cur.events_delivered)
        {
            return mismatch("events_delivered");
        }
        if req.min_verification_interval.is_some()
            && req.min_verification_interval != cur.min_verification_interval
        {
            return mismatch("min_verification_interval");
        }
        if req.inactivity_timeout.is_some() && req.inactivity_timeout != cur.inactivity_timeout {
            return mismatch("inactivity_timeout");
        }
        Ok(())
    }

    /// Update a stream (PATCH, SSF 1.0 8.1.1.3): only present receiver-supplied
    /// members change.
    pub async fn update_stream(
        &self,
        ctx: &ReceiverContext,
        req: StreamConfigRequest,
    ) -> Result<StreamConfiguration, ApiError> {
        let id = req
            .stream_id
            .clone()
            .ok_or_else(|| ApiError::bad_request("stream_id is required"))?;
        let mut rec = self.owned(ctx, &id).await?;
        Self::check_transmitter_supplied(&rec.config, &req)?;
        if let Some(d) = req.delivery {
            rec.config.delivery = self.resolve_delivery(&id, Some(d))?;
        }
        if let Some(er) = req.events_requested {
            rec.config.events_delivered = intersect(&self.opts.events_supported, Some(&er));
            rec.config.events_requested = Some(er);
        }
        if let Some(desc) = req.description {
            rec.config.description = Some(desc);
        }
        Ok(self.touch(rec).await?.config)
    }

    /// Replace a stream (PUT, SSF 1.0 8.1.1.4): missing receiver-supplied members
    /// are deleted.
    pub async fn replace_stream(
        &self,
        ctx: &ReceiverContext,
        req: StreamConfigRequest,
    ) -> Result<StreamConfiguration, ApiError> {
        let id = req
            .stream_id
            .clone()
            .ok_or_else(|| ApiError::bad_request("stream_id is required"))?;
        let mut rec = self.owned(ctx, &id).await?;
        Self::check_transmitter_supplied(&rec.config, &req)?;
        rec.config.delivery = self.resolve_delivery(&id, req.delivery)?;
        rec.config.events_delivered = intersect(&self.opts.events_supported, req.events_requested.as_ref());
        rec.config.events_requested = req.events_requested;
        rec.config.description = req.description;
        Ok(self.touch(rec).await?.config)
    }

    /// Delete a stream (SSF 1.0 8.1.1.5).
    pub async fn delete_stream(&self, ctx: &ReceiverContext, stream_id: &str) -> Result<(), ApiError> {
        self.owned(ctx, stream_id).await?;
        self.store.delete(stream_id).await?;
        self.wake_deleted(stream_id);
        Ok(())
    }

    /// Read stream status (SSF 1.0 8.1.2.1).
    pub async fn get_status(&self, ctx: &ReceiverContext, stream_id: &str) -> Result<StreamStatus, ApiError> {
        let rec = self.touch(self.owned(ctx, stream_id).await?).await?;
        Ok(StreamStatus {
            stream_id: rec.config.stream_id,
            status: rec.status,
            reason: rec.reason,
        })
    }

    /// Update stream status on the receiver's request (SSF 1.0 8.1.2.2).
    pub async fn update_status(
        &self,
        ctx: &ReceiverContext,
        req: StreamStatus,
    ) -> Result<StreamStatus, ApiError> {
        if !req.status.is_known() {
            return Err(ApiError::bad_request(
                "status must be enabled, paused or disabled",
            ));
        }
        self.owned(ctx, &req.stream_id).await?;
        self.apply_status(&req.stream_id, req.status.clone(), req.reason.clone(), true)
            .await?;
        Ok(req)
    }

    /// Store a new status. The record is read right before it is written (not passed in), so
    /// changes made meanwhile, e.g. while a stream-updated event was being pushed, are kept.
    /// `touch`: also count this as receiver activity.
    async fn apply_status(
        &self,
        id: &str,
        status: StreamState,
        reason: Option<String>,
        touch: bool,
    ) -> Result<(), ApiError> {
        let mut rec = self.store.get(id).await?.ok_or_else(ApiError::not_found)?;
        rec.status = status.clone();
        rec.reason = reason;
        if touch {
            rec.last_activity = now();
        }
        self.store.update(rec.clone()).await?;
        match status {
            StreamState::Enabled if rec.config.delivery.is_poll() => {
                if !self.store.release_held(id).await?.is_empty() {
                    self.notifier(id).notify_waiters();
                }
            }
            StreamState::Enabled => {
                // Kept SETs are removed only once delivered or rejected; on a renewed
                // retryable failure they all stay kept, in order.
                self.flush_held(id).await;
            }
            StreamState::Disabled => {
                // Disabled streams do not hold events.
                self.store.take_held(id).await?;
            }
            _ => {}
        }
        Ok(())
    }

    /// Transmitter-initiated status change (SSF 1.0 8.1.5): sends a stream-updated
    /// event before pausing/disabling an enabled stream, or after (re-)enabling. A paused
    /// stream that is disabled gets no event (SSF 1.0 8.1.2.1: no events while paused).
    /// The event is never retained if its push fails.
    pub async fn set_status(
        &self,
        stream_id: &str,
        status: StreamState,
        reason: Option<String>,
    ) -> Result<PublishReport, ApiError> {
        let rec = self.store.get(stream_id).await?.ok_or_else(ApiError::not_found)?;
        let event = SecEvent::StreamUpdated(StreamUpdated {
            status: StreamStateField(status.clone()),
            reason: reason.clone(),
            ..Default::default()
        });
        let mut report = PublishReport::default();
        if status == StreamState::Enabled {
            self.apply_status(stream_id, status, reason, false).await?;
            let rec = self.store.get(stream_id).await?.ok_or_else(ApiError::not_found)?;
            self.send_stream_event(&rec, &event, &mut report).await?;
        } else {
            // SSF 1.0 8.1.5 requires the event when going from "enabled" to "paused" or
            // "disabled", sent before stopping. A stream that is already paused or disabled
            // gets no event: 8.1.2.1 says the Transmitter MUST NOT transmit events over a
            // paused or disabled stream (a paused -> disabled change is therefore silent;
            // the receiver sees it via the status endpoint).
            if rec.status == StreamState::Enabled {
                self.send_stream_event(&rec, &event, &mut report).await?;
            }
            self.apply_status(stream_id, status, reason, false).await?;
        }
        Ok(report)
    }

    async fn send_stream_event(
        &self,
        rec: &StreamRecord,
        event: &SecEvent,
        report: &mut PublishReport,
    ) -> Result<(), ApiError> {
        let subject = SubjectId::opaque(rec.config.stream_id.clone());
        let claims = SetBuilder::new(self.opts.issuer.clone())
            .audience(rec.config.aud.clone())
            .subject(subject)
            .event(event)
            .build();
        let jti = claims.jti.clone().unwrap_or_default();
        let token = self.signer.sign(&claims)?;
        // Never retained: a later status change supersedes this event, and replaying it
        // after, e.g., the receiver re-enabled the stream would report a stale status
        // (SSF 1.0 8.1.2.1 allows dropping held events that later ones make outdated).
        let outcome = self.dispatch(rec, jti.clone(), token, false).await;
        outcome.record(&rec.config.stream_id, jti, report);
        Ok(())
    }

    fn validate_subject(subject: &SubjectId) -> Result<(), ApiError> {
        let problems = subject.validate();
        if problems.is_empty() {
            Ok(())
        } else {
            Err(ApiError::bad_request(problems.join("; ")))
        }
    }

    /// Add a subject (SSF 1.0 8.1.3.2). Answer with an empty 200.
    pub async fn add_subject(&self, ctx: &ReceiverContext, req: AddSubjectRequest) -> Result<(), ApiError> {
        Self::validate_subject(&req.subject)?;
        let mut rec = self.owned(ctx, &req.stream_id).await?;
        rec.removed.retain(|s| *s != req.subject);
        if !rec.subjects.contains(&req.subject) {
            rec.subjects.push(req.subject);
        }
        self.touch(rec).await?;
        Ok(())
    }

    /// Remove a subject (SSF 1.0 8.1.3.3). Answer with 204.
    pub async fn remove_subject(
        &self,
        ctx: &ReceiverContext,
        req: RemoveSubjectRequest,
    ) -> Result<(), ApiError> {
        Self::validate_subject(&req.subject)?;
        let mut rec = self.owned(ctx, &req.stream_id).await?;
        rec.subjects.retain(|s| *s != req.subject);
        if !rec.removed.contains(&req.subject) {
            rec.removed.push(req.subject);
        }
        self.touch(rec).await?;
        Ok(())
    }

    /// Trigger a verification event (SSF 1.0 8.1.4.2). Answer with 204.
    /// Returns 429 if `min_verification_interval` is not respected.
    pub async fn request_verification(
        &self,
        ctx: &ReceiverContext,
        req: VerificationRequest,
    ) -> Result<PublishReport, ApiError> {
        let mut rec = self.owned(ctx, &req.stream_id).await?;
        let t = now();
        if let (Some(min), Some(last)) = (self.opts.min_verification_interval, rec.last_verification)
            && t - last < min as i64
        {
            return Err(ApiError::new(429, "verification requested too frequently"));
        }
        rec.last_verification = Some(t);
        let rec = self.touch(rec).await?;
        let event = SecEvent::Verification(Verification {
            state: req.state,
            ..Default::default()
        });
        let mut report = PublishReport::default();
        self.send_stream_event(&rec, &event, &mut report).await?;
        Ok(report)
    }

    /// Whether an event about `subject` should be sent on this stream.
    pub fn stream_wants_subject(&self, rec: &StreamRecord, subject: &SubjectId) -> bool {
        match self.opts.default_subjects {
            DefaultSubjects::All => !rec.removed.iter().any(|r| r.matches(subject)),
            _ => rec.subjects.iter().any(|s| s.matches(subject)),
        }
    }

    /// Publish an event about `subject` to every stream that has it in
    /// `events_delivered`, wants the subject, and is not disabled.
    pub async fn publish(
        &self,
        event: &SecEvent,
        subject: &SubjectId,
        txn: Option<String>,
    ) -> Result<PublishReport, ApiError> {
        let mut report = PublishReport::default();
        let mut jobs = Vec::new();
        for rec in self.store.list(None).await? {
            if rec.status == StreamState::Disabled
                || !rec
                    .config
                    .events_delivered
                    .iter()
                    .any(|e| e == event.event_type())
                || !self.stream_wants_subject(&rec, subject)
            {
                continue;
            }
            let mut b = SetBuilder::new(self.opts.issuer.clone())
                .audience(rec.config.aud.clone())
                .subject(subject.clone())
                .event(event);
            if let Some(t) = &txn {
                b = b.txn(t.clone());
            }
            let claims = b.build();
            let jti = claims.jti.clone().unwrap_or_default();
            let token = self.signer.sign(&claims)?;
            jobs.push((rec, jti, token));
        }
        // Deliver concurrently (bounded) so one slow receiver does not delay the others.
        let results: Vec<(String, String, Dispatch)> = futures_util::stream::iter(jobs)
            .map(|(rec, jti, token)| async move {
                let d = self
                    .dispatch(&rec, jti.clone(), token, self.opts.retain_failed_pushes)
                    .await;
                (rec.config.stream_id, jti, d)
            })
            .buffer_unordered(self.opts.max_concurrent_pushes.max(1))
            .collect()
            .await;
        for (stream_id, jti, d) in results {
            d.record(&stream_id, jti, &mut report);
        }
        Ok(report)
    }

    /// Retry SETs kept after failed pushes (see [`TransmitterOptions::retain_failed_pushes`])
    /// for every enabled push stream, oldest first. Per stream, the first SET that fails
    /// again with a retryable error stops the attempt and it and all later SETs stay kept
    /// in order (also when `retain_failed_pushes` has been turned off since); SETs the
    /// receiver rejects are dropped (and recorded in [`Self::delivery_errors`]).
    ///
    /// A kept SET is removed from the store only after it was delivered or rejected (in
    /// batches), so a crash, or dropping this future while a push is in flight, never loses
    /// kept SETs; it can at worst deliver a few SETs a second time (receivers deduplicate by
    /// `jti`). A pass that fails at once writes nothing to the store. The stream status is
    /// checked again before every push, so a pass stops as soon as the receiver pauses,
    /// disables or deletes the stream (SSF 1.0 8.1.2.1). Only one pass per stream runs at a
    /// time; a concurrent call skips streams that are already being retried.
    ///
    /// SETs published while older ones are kept are pushed directly, so after an outage the
    /// receiver can get SETs out of order. Call this periodically, e.g. from a `tokio::time::interval`.
    pub async fn retry_retained(&self) -> Result<PublishReport, ApiError> {
        let mut report = PublishReport::default();
        let streams: Vec<String> = self
            .store
            .list(None)
            .await?
            .into_iter()
            .filter(|r| r.status == StreamState::Enabled && !r.config.delivery.is_poll())
            .map(|r| r.config.stream_id)
            .collect();
        let results: Vec<Vec<(String, String, Dispatch)>> = futures_util::stream::iter(streams)
            .map(|id| async move { self.flush_held(&id).await })
            .buffer_unordered(self.opts.max_concurrent_pushes.max(1))
            .collect()
            .await;
        for (stream_id, jti, d) in results.into_iter().flatten() {
            d.record(&stream_id, jti, &mut report);
        }
        Ok(report)
    }

    /// Push the held SETs of an enabled push stream, oldest first, removing each from the store
    /// only after it was delivered or rejected. Stops at the first retryable failure, and as soon
    /// as the stream is no longer enabled.
    async fn flush_held(&self, stream_id: &str) -> Vec<(String, String, Dispatch)> {
        let id = stream_id.to_string();
        let mut out = Vec::new();
        let store_failure = |e: StoreError| Dispatch::Failed(PushError::Transport(e.to_string()), false);
        if !self.flushing.lock().expect("flush set").insert(id.clone()) {
            return out; // another pass is delivering this stream's held SETs
        }
        let _guard = FlushGuard {
            set: &self.flushing,
            id: id.clone(),
        };
        let held = match self.store.peek_held(&id).await {
            Ok(h) => h,
            Err(e) => {
                out.push((id, String::new(), store_failure(e)));
                return out;
            }
        };
        let mut done: Vec<String> = Vec::new();
        for set in held {
            // Re-read the stream before every push: the receiver may have paused, disabled or
            // deleted it during this pass (SSF 1.0 8.1.2.1: no transmission while paused).
            let rec = match self.store.get(&id).await {
                Ok(Some(r)) if r.status == StreamState::Enabled && !r.config.delivery.is_poll() => r,
                Ok(_) => break,
                Err(e) => {
                    out.push((id.clone(), set.jti, store_failure(e)));
                    break;
                }
            };
            match self.push_now(&rec, &set.jti, &set.token).await {
                Ok(()) => {
                    done.push(set.jti.clone());
                    out.push((id.clone(), set.jti, Dispatch::Pushed));
                }
                Err(e) if e.is_retryable() => {
                    // Still unreachable: this SET and all later ones stay kept, in order.
                    out.push((id.clone(), set.jti, Dispatch::Failed(e, true)));
                    break;
                }
                Err(e) => {
                    done.push(set.jti.clone());
                    out.push((id.clone(), set.jti, Dispatch::Failed(e, false)));
                }
            }
            if done.len() >= REMOVE_BATCH {
                if let Err(e) = self.store.remove_held(&id, &done).await {
                    out.push((id.clone(), String::new(), store_failure(e)));
                    return out;
                }
                done.clear();
            }
        }
        if let Err(e) = self.store.remove_held(&id, &done).await {
            out.push((id, String::new(), store_failure(e)));
        }
        out
    }

    /// Enforce `inactivity_timeout` (SSF 1.0 8.1.1) using the current time; see
    /// [`Self::expire_inactive_at`]. Call this periodically, e.g. once a minute.
    pub async fn expire_inactive(&self) -> Result<InactivityReport, ApiError> {
        self.expire_inactive_at(now()).await
    }

    /// Enforce `inactivity_timeout` (SSF 1.0 8.1.1) as of UNIX time `now`.
    ///
    /// A stream with an `inactivity_timeout` whose last eligible receiver activity is at
    /// least that many seconds before `now` gets [`TransmitterOptions::inactivity_action`].
    /// Eligible activity (which restarts the counter) is any stream management call that
    /// references the stream (read/update/replace configuration, read/update status,
    /// add/remove subject, verification) and, for poll streams, polling. Pausing or
    /// disabling sends a stream-updated event first, as the spec requires; streams that are
    /// already paused (for `Pause`) or disabled (for `Pause`/`Disable`) are left alone.
    pub async fn expire_inactive_at(&self, now: i64) -> Result<InactivityReport, ApiError> {
        let mut report = InactivityReport::default();
        for listed in self.store.list(None).await? {
            // Decide from the current record, not the list snapshot: receiver activity while
            // earlier streams were handled (e.g. during their event pushes) must count.
            let Some(rec) = self.store.get(&listed.config.stream_id).await? else {
                continue;
            };
            let Some(timeout) = rec.config.inactivity_timeout else {
                continue;
            };
            let idle = now.saturating_sub(rec.last_activity);
            if idle < 0 || (idle as u64) < timeout {
                continue;
            }
            let id = rec.config.stream_id.clone();
            let reason = Some(format!("inactivity timeout of {timeout} s elapsed"));
            match self.opts.inactivity_action {
                InactivityAction::Pause if rec.status == StreamState::Enabled => {
                    let r = self.set_status(&id, StreamState::Paused, reason).await?;
                    merge(&mut report.events, r);
                    report.paused.push(id);
                }
                InactivityAction::Disable if rec.status != StreamState::Disabled => {
                    let r = self.set_status(&id, StreamState::Disabled, reason).await?;
                    merge(&mut report.events, r);
                    report.disabled.push(id);
                }
                InactivityAction::Delete => {
                    self.store.delete(&id).await?;
                    self.wake_deleted(&id);
                    report.deleted.push(id);
                }
                _ => {}
            }
        }
        Ok(report)
    }

    /// Forget a deleted stream's notifier and wake its pending long polls, which then
    /// answer 404 instead of waiting for `long_poll_timeout`.
    fn wake_deleted(&self, stream_id: &str) {
        if let Some(n) = self.notify.lock().expect("notify map").remove(stream_id) {
            n.notify_waiters();
        }
    }

    fn notifier(&self, stream_id: &str) -> Arc<Notify> {
        self.notify
            .lock()
            .expect("notify map")
            .entry(stream_id.to_string())
            .or_insert_with(|| Arc::new(Notify::new()))
            .clone()
    }

    /// Whether the stream's held queue is below the [`Self::with_max_held`] limit.
    async fn may_hold(&self, stream_id: &str) -> Result<bool, StoreError> {
        match self.max_held {
            None => Ok(true),
            Some(max) => Ok(self.store.held_len(stream_id).await? < max),
        }
    }

    /// Deliver one SET according to the stream's status and delivery method. `retain`: keep
    /// it in the held queue if a push fails with a retryable error.
    async fn dispatch(&self, rec: &StreamRecord, jti: String, token: String, retain: bool) -> Dispatch {
        let id = &rec.config.stream_id;
        let queued = QueuedSet {
            jti,
            token,
            delivered_at: None,
        };
        let transport = |m: String| Dispatch::Failed(PushError::Transport(m), false);
        match rec.status {
            StreamState::Disabled => Dispatch::Dropped,
            StreamState::Paused => match self.may_hold(id).await {
                Ok(false) => transport("held queue full".into()),
                Ok(true) => match self.store.hold(id, queued).await {
                    Ok(()) => Dispatch::Held,
                    Err(e) => transport(e.to_string()),
                },
                Err(e) => transport(e.to_string()),
            },
            _ if rec.config.delivery.is_poll() => match self.store.enqueue(id, queued).await {
                Ok(()) => {
                    self.notifier(id).notify_waiters();
                    Dispatch::Queued
                }
                Err(e) => transport(e.to_string()),
            },
            _ => match self.push_now(rec, &queued.jti, &queued.token).await {
                Ok(()) => Dispatch::Pushed,
                Err(e) => {
                    // A stream that cannot be pushed to at all (no transport or endpoint) is a
                    // configuration problem, not an outage: nothing is kept for it.
                    let configured = self.pusher.is_some() && rec.config.delivery.endpoint_url.is_some();
                    let retained = retain
                        && configured
                        && e.is_retryable()
                        && matches!(self.may_hold(id).await, Ok(true))
                        && self.store.hold(id, queued).await.is_ok();
                    Dispatch::Failed(e, retained)
                }
            },
        }
    }

    /// Push one SET to the stream's endpoint; a rejection is recorded in the error log.
    async fn push_now(&self, rec: &StreamRecord, jti: &str, token: &str) -> Result<(), PushError> {
        let Some(pusher) = &self.pusher else {
            return Err(PushError::Transport("no push transport configured".into()));
        };
        let Some(ep) = rec.config.delivery.endpoint_url.as_deref() else {
            return Err(PushError::Transport("stream has no endpoint_url".into()));
        };
        let r = pusher
            .push(ep, rec.config.delivery.authorization_header.as_deref(), token)
            .await;
        if let Err(PushError::Rejected(e)) = &r {
            self.record_error(&rec.config.stream_id, jti, e.clone());
        }
        r
    }

    fn record_error(&self, stream_id: &str, jti: &str, err: SetErrorResponse) {
        let mut m = self.errors.lock().expect("error log");
        let v = m.entry(stream_id.to_string()).or_default();
        v.push((jti.to_string(), err));
        if v.len() > 100 {
            v.remove(0);
        }
    }

    /// Recent SET errors reported by the receiver (push 400 bodies and poll `setErrs`).
    pub fn delivery_errors(&self, stream_id: &str) -> Vec<(String, SetErrorResponse)> {
        self.errors
            .lock()
            .expect("error log")
            .get(stream_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Handle a poll request (RFC 8936) for `stream_id`.
    pub async fn poll(
        &self,
        ctx: &ReceiverContext,
        stream_id: &str,
        req: PollRequest,
    ) -> Result<PollResponse, ApiError> {
        let rec = self.touch(self.owned(ctx, stream_id).await?).await?;
        if !rec.config.delivery.is_poll() {
            return Err(ApiError::bad_request("stream does not use poll delivery"));
        }
        let mut done: Vec<String> = req.ack.clone().unwrap_or_default();
        if let Some(errs) = &req.set_errs {
            for (jti, e) in errs {
                self.record_error(stream_id, jti, e.clone());
                done.push(jti.clone());
            }
        }
        if !done.is_empty() {
            self.store.ack(stream_id, &done).await?;
        }
        if req.max_events == Some(0) {
            return Ok(PollResponse::default());
        }
        let max = req.max_events.map(|m| m as usize);
        let notified = self.notifier(stream_id);
        let wait = notified.notified();
        tokio::pin!(wait);
        wait.as_mut().enable();
        let t = now();
        let (mut sets, mut more) = self
            .store
            .fetch(stream_id, max, t, t - self.opts.redelivery_after_secs)
            .await?;
        if sets.is_empty() && req.return_immediately != Some(true) {
            let _ = tokio::time::timeout(self.opts.long_poll_timeout, wait).await;
            // The stream may have been deleted while we waited.
            if self.store.get(stream_id).await?.is_none() {
                return Err(ApiError::not_found());
            }
            let t = now();
            (sets, more) = self
                .store
                .fetch(stream_id, max, t, t - self.opts.redelivery_after_secs)
                .await?;
        }
        let sets: BTreeMap<String, String> = sets.into_iter().map(|s| (s.jti, s.token)).collect();
        Ok(PollResponse {
            sets,
            more_available: more.then_some(true),
        })
    }
}

fn merge(into: &mut PublishReport, from: PublishReport) {
    into.pushed.extend(from.pushed);
    into.queued.extend(from.queued);
    into.held.extend(from.held);
    into.failed.extend(from.failed);
    into.retained.extend(from.retained);
}

enum Dispatch {
    Pushed,
    Queued,
    Held,
    Dropped,
    /// The boolean says whether the SET was kept for a retry.
    Failed(PushError, bool),
}

impl Dispatch {
    fn record(self, stream_id: &str, jti: String, r: &mut PublishReport) {
        let id = stream_id.to_string();
        match self {
            Dispatch::Pushed => r.pushed.push((id, jti)),
            Dispatch::Queued => r.queued.push((id, jti)),
            Dispatch::Held => r.held.push((id, jti)),
            Dispatch::Dropped => {}
            Dispatch::Failed(e, retained) => {
                if retained {
                    r.retained.push((id.clone(), jti));
                }
                r.failed.push((id, e));
            }
        }
    }
}

#[cfg(test)]
mod tests;
