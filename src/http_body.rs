//! Bounded reading of HTTP response bodies.
//!
//! Every response read by this crate comes from a peer that may be hostile or broken
//! (a transmitter's configuration, JWKS, management or poll endpoint, or a receiver's
//! push endpoint). Reading the whole body unbounded lets such a peer exhaust memory with
//! a huge or endless (chunked) response, so bodies are read chunk by chunk up to a limit.

/// Why a body could not be read.
#[derive(Debug)]
pub(crate) enum BodyError {
    /// The body (or its announced `Content-Length`) exceeds the limit.
    TooLarge(usize),
    /// Network failure while reading.
    Transport(String),
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BodyError::TooLarge(limit) => write!(f, "response body exceeds the limit of {limit} bytes"),
            BodyError::Transport(e) => write!(f, "reading response body: {e}"),
        }
    }
}

/// Read at most `limit` bytes of `resp`'s body; fail as soon as more arrive.
pub(crate) async fn read_limited(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>, BodyError> {
    if resp
        .content_length()
        .is_some_and(|n| n > u64::try_from(limit).unwrap_or(u64::MAX))
    {
        return Err(BodyError::TooLarge(limit));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| BodyError::Transport(e.to_string()))?
    {
        if body.len() + chunk.len() > limit {
            return Err(BodyError::TooLarge(limit));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Like [`read_limited`] but for bodies that are only shown in error messages: keeps
/// the first `limit` bytes, drops the rest unread, and never fails.
pub(crate) async fn read_prefix(mut resp: reqwest::Response, limit: usize) -> Vec<u8> {
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = limit - body.len();
        if chunk.len() >= room {
            body.extend_from_slice(&chunk[..room]);
            break;
        }
        body.extend_from_slice(&chunk);
    }
    body
}
