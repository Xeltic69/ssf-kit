//! # ssf-kit
//!
//! OpenID Shared Signals Framework 1.0, CAEP 1.0 and RISC 1.0 (all Final, September 2025)
//! for transmitters and receivers:
//!
//! * [`subject`]: RFC 9493 subject identifiers, SSF complex subjects and subject matching.
//! * [`event`]: typed CAEP, RISC and SSF event payloads.
//! * [`set`]: Security Event Token (RFC 8417) builder, signer and verifier.
//! * [`config`] and [`stream`]: transmitter metadata and stream management models.
//! * [`transmitter`]: stream management engine with a pluggable [`transmitter::StreamStore`].
//! * [`delivery`]: push (RFC 8935) and poll (RFC 8936) delivery, both sides.
//! * [`client`] (feature `client`): HTTP client for a transmitter's management API.
//! * [`axum`] (feature `axum`): ready-made routers.
//!
//! Status: alpha. See the README for limitations and documented assumptions.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

#[macro_use]
mod macros;

pub mod config;
pub mod delivery;
pub mod event;
pub mod set;
pub mod stream;
pub mod subject;
pub mod transmitter;

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "client")]
mod http_body;

#[cfg(feature = "axum")]
pub mod axum;

pub use jsonwebtoken;
pub use jsonwebtoken::Algorithm;

pub use config::TransmitterConfiguration;
pub use event::SecEvent;
pub use set::{Audience, SetBuilder, SetClaims, SetSigner, SetVerifier, VerifiedSet};
pub use subject::{ComplexSubject, SubjectId};
