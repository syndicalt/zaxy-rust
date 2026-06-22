//! `zaxy-memory` — a Rust twin of [Zaxy](https://github.com/—/zaxy)'s Eventloom
//! append/event-chain core.
//!
//! This crate owns the *write* primitive of Zaxy's memory engine: it seals
//! typed events into hash-chained, cross-process-safe JSONL logs whose bytes
//! any Zaxy reader (`zaxy memory checkout`, integrity verification, the
//! visualizer) accepts unchanged. It deliberately does **not** reimplement
//! Zaxy's cited-synthesis / embedding retrieval (`memory checkout`), which
//! depends on an ML embedding model and a large, actively-evolving synthesis
//! layer — forking that would rot. Readers stay with Zaxy; writers come home to
//! Rust, in-process and trivially capability-contained.
//!
//! Parity contract: an event's seal is `sha256(canonical_json(<hash input>))`,
//! and a Zaxy reader verifies by recomputing from stored bytes. The two agree
//! because [`canonical_json`] reproduces CPython's
//! `json.dumps(sort_keys=True, separators=(",", ":"))` byte-for-byte.

mod canonical;
mod event;
mod log;
mod security;
mod time;

use std::path::Path;

use serde_json::Value;

pub use canonical::canonical_json;
pub use event::{Event, EventSecurity, IntegrityReport, parse_line, verify_event_chain};
pub use log::EventLog;
pub use security::ValidationError;

/// The outcome of a successful append — the same fields Zaxy's
/// `memory append --json` emits, so a caller can treat the two interchangeably.
#[derive(Debug, Clone)]
pub struct AppendOutcome {
    pub seq: u64,
    pub hash: String,
    pub event_id: Option<String>,
    pub session_id: String,
    pub event_type: String,
    pub citation: String,
}

/// A memory append failure. Distinguishes a caller-input problem (rejected
/// before any I/O) from an I/O failure, so a host can degrade honestly.
#[derive(Debug)]
pub enum ZaxyMemoryError {
    /// Invalid event type, actor, session id, or payload — nothing was written.
    Validation(ValidationError),
    /// Filesystem / locking failure while reading the tail or writing.
    Io(std::io::Error),
}

impl std::fmt::Display for ZaxyMemoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZaxyMemoryError::Validation(err) => write!(f, "{err}"),
            ZaxyMemoryError::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for ZaxyMemoryError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ZaxyMemoryError::Validation(err) => Some(err),
            ZaxyMemoryError::Io(err) => Some(err),
        }
    }
}

impl From<ValidationError> for ZaxyMemoryError {
    fn from(err: ValidationError) -> Self {
        ZaxyMemoryError::Validation(err)
    }
}

impl From<std::io::Error> for ZaxyMemoryError {
    fn from(err: std::io::Error) -> Self {
        ZaxyMemoryError::Io(err)
    }
}

/// Append one cited event to `<eventloom_dir>/<session_id>.jsonl`.
///
/// The write is sealed into the hash chain under an exclusive `flock`, so it is
/// safe against a concurrent `zaxy` CLI on the same file. The payload is
/// validated (object, ≤1 MiB) and redacted/classified exactly as Zaxy's
/// pipeline would before sealing.
pub fn append(
    eventloom_dir: &Path,
    session_id: &str,
    event_type: &str,
    actor: &str,
    payload: &Value,
) -> Result<AppendOutcome, ZaxyMemoryError> {
    let session_id = security::validate_session_id(session_id)?;
    let event_type = security::validate_event_text(event_type, "event_type")?;
    let actor = security::validate_event_text(actor, "actor")?;
    security::validate_payload(payload)?;

    let path = eventloom_dir.join(format!("{session_id}.jsonl"));
    let log = EventLog::new(path)?;
    let event = log.append(&event_type, &actor, payload, &session_id, None)?;

    Ok(AppendOutcome {
        seq: event.seq,
        hash: event.hash.clone(),
        event_id: event.id.clone(),
        session_id: event.thread.clone(),
        event_type: event.event_type.clone(),
        citation: event.citation(),
    })
}

/// Read every event from `<eventloom_dir>/<session_id>.jsonl` (both envelopes),
/// or an empty vector when the shard does not exist.
pub fn read_all(eventloom_dir: &Path, session_id: &str) -> Result<Vec<Event>, ZaxyMemoryError> {
    let session_id = security::validate_session_id(session_id)?;
    let path = eventloom_dir.join(format!("{session_id}.jsonl"));
    Ok(EventLog::new(path)?.read_all()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn append_then_read_round_trips_with_citation() {
        let dir = std::env::temp_dir().join(format!("zaxy-memory-lib-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let out = append(
            &dir,
            "memory",
            "decision.made",
            "ainix-agent",
            &json!({"summary": "scoped crate"}),
        )
        .unwrap();
        assert_eq!(out.seq, 1);
        assert_eq!(out.session_id, "memory");
        assert!(out.citation.starts_with("eventloom://memory/events/1#"));
        assert_eq!(
            out.citation,
            format!("eventloom://memory/events/1#{}", &out.hash[..12])
        );

        let events = read_all(&dir, "memory").unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].verify());
        assert!(verify_event_chain(&events, 1, None).ok);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn invalid_session_id_is_rejected_before_io() {
        let dir = std::env::temp_dir();
        let err = append(&dir, "bad/slash", "decision.made", "a", &json!({})).unwrap_err();
        assert!(matches!(err, ZaxyMemoryError::Validation(_)));
    }

    #[test]
    fn non_object_payload_is_rejected() {
        let dir = std::env::temp_dir();
        let err = append(&dir, "memory", "decision.made", "a", &json!("nope")).unwrap_err();
        assert!(matches!(err, ZaxyMemoryError::Validation(_)));
    }
}
