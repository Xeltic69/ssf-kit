//! `ssf`: command-line tool for OpenID Shared Signals (SSF 1.0, CAEP 1.0, RISC 1.0).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use ssf_kit::config::ValidationOptions;
use ssf_kit::event::uri;
use ssf_kit::jsonwebtoken::jwk::JwkSet;
use ssf_kit::set::{SetBuilder, SetSigner, SetVerifier, decode_unverified};
use ssf_kit::{Algorithm, SecEvent, SubjectId};

#[derive(Parser)]
#[command(
    name = "ssf",
    version,
    about = "OpenID Shared Signals Framework 1.0 / CAEP 1.0 / RISC 1.0 tool",
    long_about = None,
    after_help = "Exit status: 0 = success (SET or configuration valid), 1 = checked input is invalid (problems reported on stdout), 2 = usage, input or I/O error (message on stderr)."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Decode a SET without verifying the signature and check its structure.
    Decode {
        /// The SET: literal token, a file path, or `-` for stdin.
        token: String,
    },
    /// Verify a SET's signature and SSF claims (typ, iss, aud, iat, jti, events, sub_id, no sub/exp).
    Verify {
        /// The SET: literal token, a file path, or `-` for stdin.
        token: String,
        /// Expected issuer.
        #[arg(long)]
        iss: String,
        /// Accepted audience value (repeatable). Without it the audience is not checked.
        #[arg(long)]
        aud: Vec<String>,
        #[command(flatten)]
        key: VerifyKeyArgs,
        /// Reject SETs older than this many seconds (non-negative).
        #[arg(long)]
        max_age: Option<u64>,
        /// Require the `txn` claim.
        #[arg(long)]
        require_txn: bool,
    },
    /// Generate and sign a test SET.
    Generate {
        /// Issuer (`iss`).
        #[arg(long)]
        iss: String,
        /// Audience (`aud`).
        #[arg(long)]
        aud: String,
        /// Event type: full URI or short name such as `session-revoked`, `credential-change`,
        /// `account-disabled`, `verification`.
        #[arg(long, default_value = "session-revoked")]
        event: String,
        /// Event payload as JSON (default `{}`; session-revoked gets `event_timestamp`).
        #[arg(long)]
        payload: Option<String>,
        #[command(flatten)]
        subject: SubjectArgs,
        /// Transaction id (`txn`).
        #[arg(long)]
        txn: Option<String>,
        #[command(flatten)]
        key: SignKeyArgs,
        /// Also print the public JWKS (to stderr).
        #[arg(long)]
        print_jwks: bool,
    },
    /// Fetch and validate a transmitter configuration (/.well-known/ssf-configuration).
    Config {
        /// Issuer URL, e.g. https://ssf.example.com
        issuer: Option<String>,
        /// Use the legacy /.well-known/risc-configuration location.
        #[arg(long)]
        risc: bool,
        /// Validate a local JSON file instead of fetching.
        #[arg(long, conflicts_with = "risc")]
        file: Option<PathBuf>,
        /// Allow http:// for localhost (development only).
        #[arg(long)]
        allow_insecure_localhost: bool,
        /// Print the raw JSON document too.
        #[arg(long)]
        json: bool,
    },
    /// Fetch a JWKS (file or URL) and check that its keys load as SET verification keys.
    Jwks {
        /// JWKS file path or https URL (e.g. a transmitter's jwks_uri).
        source: String,
    },
    /// List the event types this tool knows.
    Events,
}

#[derive(Args)]
struct VerifyKeyArgs {
    /// JWKS file path or https URL.
    #[arg(long, group = "vkey")]
    jwks: Option<String>,
    /// PEM public key file (use with --alg).
    #[arg(long, group = "vkey")]
    key: Option<PathBuf>,
    /// Shared HS256 secret (testing only).
    #[arg(long, group = "vkey")]
    hs256_secret: Option<String>,
    /// Algorithm for --key: RS256, ES256, PS256, RS384, ES384, ...
    #[arg(long, default_value = "ES256")]
    alg: String,
}

#[derive(Args)]
struct SignKeyArgs {
    /// PEM private key file (PKCS#8). Generate one with:
    /// openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out key.pem
    #[arg(long, group = "skey")]
    key: Option<PathBuf>,
    /// Shared HS256 secret (testing only).
    #[arg(long, group = "skey")]
    hs256_secret: Option<String>,
    /// Algorithm for --key.
    #[arg(long, default_value = "ES256")]
    alg: String,
    /// Key id (`kid` header).
    #[arg(long)]
    kid: Option<String>,
}

#[derive(Args)]
struct SubjectArgs {
    /// Subject as an email identifier.
    #[arg(long, group = "subj")]
    sub_email: Option<String>,
    /// Subject as an opaque identifier.
    #[arg(long, group = "subj")]
    sub_opaque: Option<String>,
    /// Subject as a full JSON subject identifier (any RFC 9493 / SSF format, incl. complex).
    #[arg(long, group = "subj")]
    sub_id: Option<String>,
}

/// Stdout error other than a closed pipe, reported once at exit.
static STDOUT_ERROR: OnceLock<String> = OnceLock::new();

/// `println!` replacement that never panics: a closed pipe (`ssf decode ... | head -1`)
/// silently stops the output, any other write error is reported at exit (status 2).
macro_rules! out {
    ($($arg:tt)*) => { emit(format_args!($($arg)*)) };
}

fn emit(args: std::fmt::Arguments<'_>) {
    let mut o = std::io::stdout().lock();
    if let Err(e) = o.write_fmt(args).and_then(|()| o.write_all(b"\n"))
        && e.kind() != std::io::ErrorKind::BrokenPipe
    {
        let _ = STDOUT_ERROR.set(format!("writing to stdout: {e}"));
    }
}

fn read_token(arg: &str) -> Result<String, String> {
    let token = if arg == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("reading stdin: {e}"))?;
        s
    } else {
        let p = PathBuf::from(arg);
        if arg.len() < 4096 && p.is_file() {
            std::fs::read_to_string(&p).map_err(|e| format!("{arg}: {e}"))?
        } else if !arg.contains('.') && !arg.trim().is_empty() {
            let shown: String = arg.chars().take(60).collect();
            return Err(format!(
                "`{shown}` is neither an existing file nor a compact JWS (header.payload.signature)"
            ));
        } else {
            arg.to_string()
        }
    };
    let token = token.trim();
    if token.is_empty() {
        return Err("the SET is empty".into());
    }
    Ok(token.to_string())
}

fn parse_alg(s: &str) -> Result<Algorithm, String> {
    s.parse::<Algorithm>()
        .map_err(|_| format!("unknown algorithm {s}"))
}

fn resolve_event(name: &str) -> Result<String, String> {
    // RFC 8417 2.2: event type identifiers are URIs.
    if name.contains(':') {
        return Ok(name.to_string());
    }
    uri::ALL
        .iter()
        .find(|u| u.rsplit('/').next() == Some(name))
        .map(|s| s.to_string())
        .ok_or_else(|| {
            format!("unknown event type `{name}`: give a full URI or a short name listed by `ssf events`")
        })
}

fn pretty(v: &impl serde::Serialize) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

fn summarize(claims: &Value) -> Vec<String> {
    let mut notes = Vec::new();
    match serde_json::from_value::<ssf_kit::SetClaims>(claims.clone()) {
        Err(e) => notes.push(format!("problem: claims do not parse as an SSF SET: {e}")),
        Ok(c) => {
            match c.typed_events() {
                Ok(evs) => {
                    if evs.len() > 1 {
                        notes.push(
                            "events claim has more than one event (SSF 4.2.1: SHOULD contain one)".into(),
                        );
                    }
                    for ev in evs {
                        let known = !matches!(ev, SecEvent::Unknown { .. });
                        notes.push(format!(
                            "event: {} ({})",
                            ev.event_type(),
                            if known { "known type" } else { "unknown type" }
                        ));
                        notes.extend(ev.validate().into_iter().map(|p| format!("problem: {p}")));
                    }
                }
                Err(e) => notes.push(format!("problem: event payload does not parse: {e}")),
            }
            match &c.sub_id {
                None => notes.push("problem: sub_id missing (SSF 3.1 requires it)".into()),
                Some(s) => {
                    notes.push(format!("sub_id format: {}", s.format()));
                    notes.extend(s.validate().into_iter().map(|p| format!("problem: {p}")));
                }
            }
            for forbidden in ["sub", "exp"] {
                if claims.get(forbidden).is_some() {
                    notes.push(format!("problem: `{forbidden}` must not be present in SSF SETs"));
                }
            }
            if c.txn.is_none() {
                notes.push("note: no txn claim (SSF 4.1.9: SHOULD be set)".into());
            }
        }
    }
    notes
}

async fn load_jwks(src: &str) -> Result<JwkSet, String> {
    if src.starts_with("https://") || src.starts_with("http://") {
        ssf_kit::client::fetch_jwks(src).await.map_err(|e| e.to_string())
    } else {
        let s = std::fs::read_to_string(src).map_err(|e| format!("{src}: {e}"))?;
        serde_json::from_str(&s).map_err(|e| format!("{src}: {e}"))
    }
}

async fn run(cli: Cli) -> Result<bool, String> {
    match cli.cmd {
        Cmd::Decode { token } => {
            let token = read_token(&token)?;
            let (header, claims) = decode_unverified(&token).map_err(|e| e.to_string())?;
            out!("header:\n{}", pretty(&header));
            out!("claims:\n{}", pretty(&claims));
            out!("signature: NOT verified (use `ssf verify`)");
            let mut notes = summarize(&claims);
            let typ = header.typ.as_deref().map(str::to_ascii_lowercase);
            if !matches!(
                typ.as_deref(),
                Some("secevent+jwt") | Some("application/secevent+jwt")
            ) {
                notes.insert(
                    0,
                    format!(
                        "problem: typ header is {:?}, SSF requires secevent+jwt",
                        header.typ
                    ),
                );
            }
            // Exit non-zero when any structural problem was reported.
            let bad = notes.iter().any(|n| n.starts_with("problem"));
            for n in notes {
                out!("{n}");
            }
            Ok(!bad)
        }
        Cmd::Verify {
            token,
            iss,
            aud,
            key,
            max_age,
            require_txn,
        } => {
            let token = read_token(&token)?;
            let mut v = SetVerifier::new(iss);
            if !aud.is_empty() {
                v = v.with_audience(aud);
            }
            v.max_age = max_age.map(|m| i64::try_from(m).unwrap_or(i64::MAX));
            v.require_txn = require_txn;
            v = if let Some(src) = key.jwks {
                v.with_jwks(&load_jwks(&src).await?).map_err(|e| e.to_string())?
            } else if let Some(path) = key.key {
                let pem = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                v.with_pem(parse_alg(&key.alg)?, &pem, None)
                    .map_err(|e| e.to_string())?
            } else if let Some(secret) = key.hs256_secret {
                v.with_hs256(secret.as_bytes()).map_err(|e| e.to_string())?
            } else {
                return Err("one of --jwks, --key or --hs256-secret is required".into());
            };
            match v.verify(&token) {
                Ok(set) => {
                    out!("VALID");
                    out!("claims:\n{}", pretty(&set.claims));
                    for n in summarize(&serde_json::to_value(&set.claims).unwrap_or_default()) {
                        out!("{n}");
                    }
                    Ok(true)
                }
                Err(e) => {
                    out!("INVALID: {e} (RFC 8935 error code: {})", e.error_code());
                    Ok(false)
                }
            }
        }
        Cmd::Generate {
            iss,
            aud,
            event,
            payload,
            subject,
            txn,
            key,
            print_jwks,
        } => {
            let event_type = resolve_event(&event)?;
            let mut payload: Value = match payload {
                Some(p) => {
                    serde_json::from_str(&p).map_err(|e| format!("--payload is not valid JSON: {e}"))?
                }
                None => json!({}),
            };
            // RFC 8417 2.2: each event payload is a JSON object.
            if !payload.is_object() {
                return Err("--payload must be a JSON object".into());
            }
            if event_type == uri::SESSION_REVOKED && payload.get("event_timestamp").is_none() {
                payload["event_timestamp"] = json!(ssf_kit::set::now());
            }
            let ev = SecEvent::from_parts(&event_type, payload).map_err(|e| format!("payload: {e}"))?;
            let sub = if let Some(e) = subject.sub_email {
                SubjectId::email(e)
            } else if let Some(o) = subject.sub_opaque {
                SubjectId::opaque(o)
            } else if let Some(j) = subject.sub_id {
                serde_json::from_str(&j)
                    .map_err(|e| format!("--sub-id is not a valid subject identifier: {e}"))?
            } else {
                return Err("one of --sub-email, --sub-opaque or --sub-id is required".into());
            };
            for p in ev.validate().into_iter().chain(sub.validate()) {
                eprintln!("warning: {p}");
            }
            let mut b = SetBuilder::new(iss).audience(aud).subject(sub).event(&ev);
            if let Some(t) = txn {
                b = b.txn(t);
            }
            let signer = if let Some(path) = key.key {
                let pem = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                SetSigner::from_pem(parse_alg(&key.alg)?, &pem, key.kid).map_err(|e| e.to_string())?
            } else if let Some(secret) = key.hs256_secret {
                SetSigner::hs256(secret.as_bytes(), key.kid).map_err(|e| e.to_string())?
            } else {
                return Err("one of --key or --hs256-secret is required".into());
            };
            out!("{}", signer.sign(&b.build()).map_err(|e| e.to_string())?);
            if print_jwks {
                eprintln!("{}", pretty(&signer.jwks().map_err(|e| e.to_string())?));
            }
            Ok(true)
        }
        Cmd::Config {
            issuer,
            risc,
            file,
            allow_insecure_localhost,
            json,
        } => {
            let opts = ValidationOptions {
                allow_insecure_localhost,
            };
            let (raw, config, findings, source) = if let Some(path) = file {
                let s = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                let raw: Value = serde_json::from_str(&s).map_err(|e| format!("invalid JSON: {e}"))?;
                let config: ssf_kit::TransmitterConfiguration = serde_json::from_value(raw.clone())
                    .map_err(|e| format!("not a transmitter configuration: {e}"))?;
                let f = config.validate(issuer.as_deref(), &opts);
                (raw, config, f, path.display().to_string())
            } else {
                let issuer = issuer.ok_or("ISSUER or --file is required")?;
                let r = ssf_kit::client::fetch_configuration(&issuer, risc, &opts)
                    .await
                    .map_err(|e| e.to_string())?;
                (r.raw, r.config, r.findings, r.url)
            };
            out!("source: {source}");
            if json {
                out!("{}", pretty(&raw));
            }
            out!("issuer: {}", config.issuer);
            out!(
                "spec_version: {}",
                config.spec_version.as_deref().unwrap_or("(absent)")
            );
            out!(
                "delivery_methods_supported: {}",
                config
                    .delivery_methods_supported
                    .as_ref()
                    .map(|v| v.join(", "))
                    .unwrap_or_else(|| "(absent)".into())
            );
            let endpoints = [
                ("jwks_uri", &config.jwks_uri),
                ("configuration_endpoint", &config.configuration_endpoint),
                ("status_endpoint", &config.status_endpoint),
                ("add_subject_endpoint", &config.add_subject_endpoint),
                ("remove_subject_endpoint", &config.remove_subject_endpoint),
                ("verification_endpoint", &config.verification_endpoint),
            ];
            for (k, v) in endpoints {
                out!("{k}: {}", v.as_deref().unwrap_or("(absent)"));
            }
            if !config.extra.is_empty() {
                let keys: Vec<&String> = config.extra.keys().collect();
                out!("non-SSF members: {keys:?}");
            }
            let errors = findings.iter().filter(|f| f.error).count();
            for f in &findings {
                out!("{f}");
            }
            out!(
                "result: {} ({errors} errors, {} warnings)",
                if errors == 0 { "VALID" } else { "INVALID" },
                findings.len() - errors
            );
            Ok(errors == 0)
        }
        Cmd::Jwks { source } => {
            let set = load_jwks(&source).await?;
            let mut usable = 0;
            for k in &set.keys {
                let alg = k
                    .common
                    .key_algorithm
                    .map(|a| format!("{a:?}"))
                    .unwrap_or_else(|| "(none)".into());
                let kid = k.common.key_id.as_deref().unwrap_or("(none)");
                let one = JwkSet {
                    keys: vec![k.clone()],
                };
                let ok = SetVerifier::new("x").with_jwks(&one).is_ok();
                usable += usize::from(ok);
                out!("kid={kid} alg={alg} loads={ok}");
            }
            out!(
                "result: {usable}/{} keys usable for SET verification",
                set.keys.len()
            );
            Ok(usable > 0)
        }
        Cmd::Events => {
            for u in uri::ALL {
                out!("{u}");
            }
            Ok(true)
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let result = run(Cli::parse()).await;
    if let Some(e) = STDOUT_ERROR.get() {
        eprintln!("error: {e}");
        return ExitCode::from(2);
    }
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
