//! Ready-made axum routers (feature `axum`).
//!
//! * [`transmitter_router`]: `/.well-known/ssf-configuration`, JWKS, the stream
//!   management endpoints (SSF 1.0 Section 8) and the poll endpoint (RFC 8936).
//! * [`receiver_router`]: an RFC 8935 push endpoint.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{WELL_KNOWN_SSF, well_known_url};
use crate::delivery::{SetErrorCode, SetErrorResponse, SetReceiver};
use crate::transmitter::{ApiError, Authenticator, ReceiverContext, StreamStore, Transmitter};

struct TxState<S: StreamStore> {
    engine: Arc<Transmitter<S>>,
    auth: Arc<dyn Authenticator>,
}

type St<S> = State<Arc<TxState<S>>>;

fn no_store(mut r: Response) -> Response {
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn json<T: Serialize>(status: StatusCode, v: &T) -> Response {
    no_store((status, axum::Json(v)).into_response())
}

fn empty(status: StatusCode) -> Response {
    no_store(status.into_response())
}

fn api_err(e: ApiError) -> Response {
    let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    no_store((status, e.message).into_response())
}

fn parse<T: DeserializeOwned>(body: &Bytes) -> Result<T, Response> {
    serde_json::from_slice(body)
        .map_err(|e| api_err(ApiError::new(400, format!("invalid request body: {e}"))))
}

fn authenticate<S: StreamStore>(st: &TxState<S>, headers: &HeaderMap) -> Result<ReceiverContext, Response> {
    let a = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    st.auth.authenticate(a).ok_or_else(|| {
        let mut r = empty(StatusCode::UNAUTHORIZED);
        r.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        r
    })
}

macro_rules! tri {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(r) => return r,
        }
    };
}

async fn well_known<S: StreamStore>(State(st): St<S>) -> Response {
    json(StatusCode::OK, &st.engine.configuration())
}

async fn jwks<S: StreamStore>(State(st): St<S>) -> Response {
    match st.engine.jwks() {
        Ok(k) => json(StatusCode::OK, &k),
        Err(e) => api_err(e.into()),
    }
}

async fn create<S: StreamStore>(State(st): St<S>, h: HeaderMap, body: Bytes) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    let req = tri!(parse(&body));
    match st.engine.create_stream(&ctx, req).await {
        Ok(c) => json(StatusCode::CREATED, &c),
        Err(e) => api_err(e),
    }
}

async fn read<S: StreamStore>(
    State(st): St<S>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    match q.get("stream_id") {
        Some(id) => match st.engine.get_stream(&ctx, id).await {
            Ok(c) => json(StatusCode::OK, &c),
            Err(e) => api_err(e),
        },
        None => match st.engine.list_streams(&ctx).await {
            Ok(v) => json(StatusCode::OK, &v),
            Err(e) => api_err(e),
        },
    }
}

async fn patch<S: StreamStore>(State(st): St<S>, h: HeaderMap, body: Bytes) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    let req = tri!(parse(&body));
    match st.engine.update_stream(&ctx, req).await {
        Ok(c) => json(StatusCode::OK, &c),
        Err(e) => api_err(e),
    }
}

async fn put<S: StreamStore>(State(st): St<S>, h: HeaderMap, body: Bytes) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    let req = tri!(parse(&body));
    match st.engine.replace_stream(&ctx, req).await {
        Ok(c) => json(StatusCode::OK, &c),
        Err(e) => api_err(e),
    }
}

async fn delete<S: StreamStore>(
    State(st): St<S>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    let Some(id) = q.get("stream_id") else {
        return api_err(ApiError::new(400, "stream_id query parameter is required"));
    };
    match st.engine.delete_stream(&ctx, id).await {
        Ok(()) => empty(StatusCode::NO_CONTENT),
        Err(e) => api_err(e),
    }
}

async fn status_get<S: StreamStore>(
    State(st): St<S>,
    h: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    let Some(id) = q.get("stream_id") else {
        return api_err(ApiError::new(400, "stream_id query parameter is required"));
    };
    match st.engine.get_status(&ctx, id).await {
        Ok(s) => json(StatusCode::OK, &s),
        Err(e) => api_err(e),
    }
}

async fn status_post<S: StreamStore>(State(st): St<S>, h: HeaderMap, body: Bytes) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    let req = tri!(parse(&body));
    match st.engine.update_status(&ctx, req).await {
        Ok(s) => json(StatusCode::OK, &s),
        Err(e) => api_err(e),
    }
}

async fn add_subject<S: StreamStore>(State(st): St<S>, h: HeaderMap, body: Bytes) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    let req = tri!(parse(&body));
    match st.engine.add_subject(&ctx, req).await {
        Ok(()) => empty(StatusCode::OK),
        Err(e) => api_err(e),
    }
}

async fn remove_subject<S: StreamStore>(State(st): St<S>, h: HeaderMap, body: Bytes) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    let req = tri!(parse(&body));
    match st.engine.remove_subject(&ctx, req).await {
        Ok(()) => empty(StatusCode::NO_CONTENT),
        Err(e) => api_err(e),
    }
}

async fn verify<S: StreamStore>(State(st): St<S>, h: HeaderMap, body: Bytes) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    let req = tri!(parse(&body));
    match st.engine.request_verification(&ctx, req).await {
        Ok(_) => empty(StatusCode::NO_CONTENT),
        Err(e) => api_err(e),
    }
}

async fn poll<S: StreamStore>(
    State(st): St<S>,
    h: HeaderMap,
    Path(stream_id): Path<String>,
    body: Bytes,
) -> Response {
    let ctx = tri!(authenticate(&st, &h));
    // RFC 8936 2.5.1: invalid poll requests get 400 with an undefined body.
    let req = if body.is_empty() {
        Default::default()
    } else {
        tri!(parse(&body))
    };
    match st.engine.poll(&ctx, &stream_id, req).await {
        Ok(r) => json(StatusCode::OK, &r),
        Err(e) => api_err(e),
    }
}

/// Router for all transmitter endpoints, using the paths in
/// [`crate::transmitter::EndpointPaths`]. The well-known path is derived from the
/// issuer per SSF 1.0 7.2 (path issuers get `/.well-known/ssf-configuration/<path>`).
pub fn transmitter_router<S: StreamStore>(
    engine: Arc<Transmitter<S>>,
    auth: Arc<dyn Authenticator>,
) -> Router {
    let opts = engine.options().clone();
    let wk = well_known_url(&opts.issuer, WELL_KNOWN_SSF)
        .map(|u| u.path().to_string())
        .unwrap_or_else(|_| WELL_KNOWN_SSF.to_string());
    let p = &opts.paths;
    let state = Arc::new(TxState { engine, auth });
    Router::new()
        .route(&wk, get(well_known::<S>))
        .route(&p.jwks, get(jwks::<S>))
        .route(
            &p.configuration,
            post(create::<S>)
                .get(read::<S>)
                .patch(patch::<S>)
                .put(put::<S>)
                .delete(delete::<S>),
        )
        .route(&p.status, get(status_get::<S>).post(status_post::<S>))
        .route(&p.add_subject, post(add_subject::<S>))
        .route(&p.remove_subject, post(remove_subject::<S>))
        .route(&p.verification, post(verify::<S>))
        .route(&format!("{}/{{stream_id}}", p.poll), post(poll::<S>))
        .with_state(state)
}

struct RxState {
    receiver: Arc<SetReceiver>,
    authorization: Option<String>,
}

async fn push_endpoint(State(st): State<Arc<RxState>>, h: HeaderMap, body: Bytes) -> Response {
    if let Some(expected) = &st.authorization {
        let got = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
        if got != Some(expected.as_str()) {
            // RFC 8935 2.3/2.4 and Figure 4: a transmitter that cannot be authenticated
            // gets 400 with err "authentication_failed" (not a bare 401).
            let description = if got.is_none() {
                "missing Authorization header"
            } else {
                "Authorization header not accepted"
            };
            let err = SetErrorResponse::new(SetErrorCode::AuthenticationFailed, description);
            st.receiver.report_rejection(None, &err);
            return set_error(err);
        }
    }
    let ct = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok());
    let outcome = st.receiver.handle_push(ct, &body);
    match outcome.error {
        None => StatusCode::ACCEPTED.into_response(),
        Some(err) => set_error(err),
    }
}

/// RFC 8935 2.3 error response: 400, JSON body, Content-Language.
fn set_error(err: SetErrorResponse) -> Response {
    let mut r = (StatusCode::BAD_REQUEST, axum::Json(err)).into_response();
    r.headers_mut()
        .insert(header::CONTENT_LANGUAGE, HeaderValue::from_static("en"));
    r
}

/// Router with an RFC 8935 push endpoint at `path`. Accepted SETs are forwarded to
/// the [`SetReceiver`]'s sink. If `authorization` is set, requests must carry exactly
/// this `Authorization` header (the value given to the transmitter as the stream's
/// `authorization_header`); otherwise they get `400` with `err: authentication_failed`
/// as in RFC 8935 Figure 4.
pub fn receiver_router(path: &str, receiver: Arc<SetReceiver>, authorization: Option<String>) -> Router {
    Router::new()
        .route(path, post(push_endpoint))
        .with_state(Arc::new(RxState {
            receiver,
            authorization,
        }))
}
