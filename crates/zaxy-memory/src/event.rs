//! The Eventloom event model and its two on-disk envelopes, ported from
//! `zaxy.event`. An event seals itself with a SHA-256 hash over a canonical
//! encoding of its content and links to its predecessor via `prev_hash`,
//! forming a tamper-evident chain. Two envelopes coexist in one log:
//!
//! * **`zaxy.legacy`** — a flat record; the hash covers
//!   `{seq,timestamp,type,actor,thread,payload,prev_hash[,security]}`.
//! * **`eventloom.v1`** — `{id,type,actorId,threadId,...,payload,integrity}`;
//!   the hash covers `{"event": <unsigned envelope>, "previousHash": <prev>}`
//!   and the security block rides inside `payload.__zaxy_security`.
//!
//! A reader recomputes an event's hash from its *stored* content, so the crate
//! and Zaxy agree as long as [`crate::canonical::canonical_json`] matches
//! CPython byte-for-byte.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::canonical::canonical_json;
use crate::security::{SecuredPayload, secure_payload};

const ZAXY_SECURITY_PAYLOAD_KEY: &str = "__zaxy_security";

/// `^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$` — an event type is v1-eligible only
/// when it is dotted (e.g. `decision.made`); bare types stay legacy.
static V1_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)+$").expect("valid v1 type regex")
});

/// `evt_zaxy_<12 digits>_<16 hex>` — Zaxy-authored v1 ids encode the sequence.
static V1_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^evt_zaxy_(\d{12})_[a-f0-9]{16}$").expect("valid v1 id regex"));

/// Security classification metadata for a sealed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSecurity {
    pub sensitivity: String,
    pub redacted_paths: Vec<String>,
}

impl EventSecurity {
    fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert(
            "sensitivity".to_string(),
            Value::String(self.sensitivity.clone()),
        );
        map.insert(
            "redacted_paths".to_string(),
            Value::Array(
                self.redacted_paths
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        Value::Object(map)
    }
}

/// A single immutable Eventloom event.
#[derive(Debug, Clone)]
pub struct Event {
    pub seq: u64,
    pub timestamp: String,
    pub event_type: String,
    pub actor: String,
    pub thread: String,
    pub payload: Value,
    pub security: Option<EventSecurity>,
    pub prev_hash: Option<String>,
    pub hash: String,
    pub id: Option<String>,
    pub parent_event_id: Option<String>,
    pub caused_by: Vec<String>,
    pub envelope_version: String,
}

impl Event {
    /// Legacy canonical bytes: the hash input for `zaxy.legacy` events.
    fn legacy_canonical(&self) -> String {
        let mut obj = Map::new();
        obj.insert("seq".to_string(), Value::from(self.seq));
        obj.insert(
            "timestamp".to_string(),
            Value::String(self.timestamp.clone()),
        );
        obj.insert("type".to_string(), Value::String(self.event_type.clone()));
        obj.insert("actor".to_string(), Value::String(self.actor.clone()));
        obj.insert("thread".to_string(), Value::String(self.thread.clone()));
        obj.insert("payload".to_string(), self.payload.clone());
        obj.insert(
            "prev_hash".to_string(),
            self.prev_hash.clone().map_or(Value::Null, Value::String),
        );
        if let Some(security) = &self.security {
            obj.insert("security".to_string(), security.to_value());
        }
        canonical_json(&Value::Object(obj))
    }

    /// The unsigned `eventloom.v1` envelope (the `"event"` half of the v1 hash
    /// input and the body of the written line).
    fn v1_unsigned(&self) -> Value {
        let mut payload = match &self.payload {
            Value::Object(map) => map.clone(),
            _ => Map::new(),
        };
        if let Some(security) = &self.security {
            payload.insert(ZAXY_SECURITY_PAYLOAD_KEY.to_string(), security.to_value());
        }
        let id = self.id.clone().unwrap_or_else(|| {
            v1_event_id(self.seq, &self.event_type, &self.actor, &self.timestamp)
        });
        let mut obj = Map::new();
        obj.insert("id".to_string(), Value::String(id));
        obj.insert("type".to_string(), Value::String(self.event_type.clone()));
        obj.insert("actorId".to_string(), Value::String(self.actor.clone()));
        obj.insert("threadId".to_string(), Value::String(self.thread.clone()));
        obj.insert(
            "parentEventId".to_string(),
            self.parent_event_id
                .clone()
                .map_or(Value::Null, Value::String),
        );
        obj.insert(
            "causedBy".to_string(),
            Value::Array(self.caused_by.iter().cloned().map(Value::String).collect()),
        );
        obj.insert(
            "timestamp".to_string(),
            Value::String(self.timestamp.clone()),
        );
        obj.insert("payload".to_string(), Value::Object(payload));
        Value::Object(obj)
    }

    /// Recompute the seal and confirm it matches the stored hash.
    pub fn verify(&self) -> bool {
        let expected = if self.envelope_version == "eventloom.v1" {
            strip_sha256_prefix(&v1_hash(
                &self.v1_unsigned(),
                with_sha256_prefix(self.prev_hash.as_deref()).as_deref(),
            ))
        } else {
            sha256_hex(self.legacy_canonical().as_bytes())
        };
        self.hash == expected
    }

    /// `eventloom://<thread>/events/<seq>#<hash[:12]>`.
    pub fn citation(&self) -> String {
        let short = self.hash.get(..12).unwrap_or(&self.hash);
        format!("eventloom://{}/events/{}#{}", self.thread, self.seq, short)
    }

    /// Serialize to the JSONL line a Zaxy reader will accept. Keys are emitted
    /// in canonical (sorted, `ensure_ascii`) form; Zaxy reads by field name and
    /// re-canonicalizes to verify, so order is immaterial to correctness.
    pub fn to_jsonl_line(&self) -> String {
        if self.envelope_version == "eventloom.v1" {
            let mut envelope = match self.v1_unsigned() {
                Value::Object(map) => map,
                _ => Map::new(),
            };
            let mut integrity = Map::new();
            integrity.insert(
                "hash".to_string(),
                with_sha256_prefix(Some(&self.hash)).map_or(Value::Null, Value::String),
            );
            integrity.insert(
                "previousHash".to_string(),
                with_sha256_prefix(self.prev_hash.as_deref()).map_or(Value::Null, Value::String),
            );
            envelope.insert("integrity".to_string(), Value::Object(integrity));
            canonical_json(&Value::Object(envelope))
        } else {
            let mut obj = Map::new();
            obj.insert("seq".to_string(), Value::from(self.seq));
            obj.insert(
                "timestamp".to_string(),
                Value::String(self.timestamp.clone()),
            );
            obj.insert("type".to_string(), Value::String(self.event_type.clone()));
            obj.insert("actor".to_string(), Value::String(self.actor.clone()));
            obj.insert("thread".to_string(), Value::String(self.thread.clone()));
            obj.insert("payload".to_string(), self.payload.clone());
            obj.insert(
                "security".to_string(),
                self.security
                    .as_ref()
                    .map_or(Value::Null, EventSecurity::to_value),
            );
            obj.insert(
                "prev_hash".to_string(),
                self.prev_hash.clone().map_or(Value::Null, Value::String),
            );
            obj.insert("hash".to_string(), Value::String(self.hash.clone()));
            obj.insert(
                "id".to_string(),
                self.id.clone().map_or(Value::Null, Value::String),
            );
            obj.insert(
                "parent_event_id".to_string(),
                self.parent_event_id
                    .clone()
                    .map_or(Value::Null, Value::String),
            );
            obj.insert(
                "caused_by".to_string(),
                Value::Array(self.caused_by.iter().cloned().map(Value::String).collect()),
            );
            obj.insert(
                "envelope_version".to_string(),
                Value::String(self.envelope_version.clone()),
            );
            canonical_json(&Value::Object(obj))
        }
    }
}

/// Result of verifying a contiguous run of events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityReport {
    pub ok: bool,
    pub total_events: usize,
    pub broken_at_seq: Option<u64>,
    pub broken_reason: Option<String>,
}

/// Verify a whole log (or a tail segment, given the preceding `first_seq` /
/// `prev_hash`): per-event seals, monotonic sequence, and chain links.
pub fn verify_event_chain(
    events: &[Event],
    first_seq: u64,
    prev_hash: Option<String>,
) -> IntegrityReport {
    let total = events.len();
    if total == 0 {
        return IntegrityReport {
            ok: true,
            total_events: 0,
            broken_at_seq: None,
            broken_reason: None,
        };
    }
    for (index, ev) in events.iter().enumerate() {
        let expected_seq = first_seq + index as u64;
        if ev.seq != expected_seq {
            return broken(
                total,
                ev.seq,
                format!(
                    "Event sequence expected {expected_seq} but found {}",
                    ev.seq
                ),
            );
        }
        if !ev.verify() {
            return broken(total, ev.seq, format!("Event {} hash mismatch", ev.seq));
        }
        let expected_prev = if index == 0 {
            prev_hash.as_deref()
        } else {
            Some(events[index - 1].hash.as_str())
        };
        if expected_seq == 1 {
            if ev.prev_hash.is_some() {
                return broken(total, ev.seq, "First event has prev_hash set".to_string());
            }
        } else if ev.prev_hash.as_deref() != expected_prev {
            return broken(
                total,
                ev.seq,
                format!("Event {} prev_hash does not link to previous", ev.seq),
            );
        }
    }
    IntegrityReport {
        ok: true,
        total_events: total,
        broken_at_seq: None,
        broken_reason: None,
    }
}

fn broken(total: usize, seq: u64, reason: String) -> IntegrityReport {
    IntegrityReport {
        ok: false,
        total_events: total,
        broken_at_seq: Some(seq),
        broken_reason: Some(reason),
    }
}

/// Seal a new event. Mirrors `EventLog._build_event`: redact + classify the
/// payload, then compute the id (v1 only) and the envelope-appropriate hash.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_event(
    seq: u64,
    prev_hash: Option<String>,
    event_type: String,
    actor: String,
    payload: &Value,
    thread: String,
    timestamp: String,
    write_v1: bool,
) -> Event {
    let SecuredPayload {
        payload: safe_payload,
        sensitivity,
        redacted_paths,
    } = secure_payload(payload);
    let security = EventSecurity {
        sensitivity,
        redacted_paths,
    };
    let mut event = Event {
        seq,
        timestamp,
        event_type,
        actor,
        thread,
        payload: safe_payload,
        security: Some(security),
        prev_hash: prev_hash.clone(),
        hash: String::new(),
        id: None,
        parent_event_id: None,
        caused_by: Vec::new(),
        envelope_version: if write_v1 {
            "eventloom.v1"
        } else {
            "zaxy.legacy"
        }
        .to_string(),
    };
    if write_v1 {
        event.id = Some(v1_event_id(
            event.seq,
            &event.event_type,
            &event.actor,
            &event.timestamp,
        ));
        let unsigned = event.v1_unsigned();
        event.hash = strip_sha256_prefix(&v1_hash(
            &unsigned,
            with_sha256_prefix(prev_hash.as_deref()).as_deref(),
        ));
    } else {
        event.hash = sha256_hex(event.legacy_canonical().as_bytes());
    }
    event
}

/// Decide the envelope for a fresh append: v1 only when the event type is dotted
/// *and* the existing tail (if any) is already v1. Mirrors
/// `_should_write_eventloom_v1_from_tail`.
pub(crate) fn should_write_v1(last_record: Option<&Value>, event_type: &str) -> bool {
    if let Some(record) = last_record
        && !is_eventloom_v1_record(record)
    {
        return false;
    }
    V1_TYPE_RE.is_match(event_type)
}

/// Parse one JSONL line into an [`Event`], detecting the envelope. `seq_hint` is
/// the 1-indexed physical position, used only for native v1 ids without an
/// encoded sequence.
pub fn parse_line(line: &str, seq_hint: Option<u64>) -> Result<Event, String> {
    let record: Value =
        serde_json::from_str(line).map_err(|e| format!("invalid JSON line: {e}"))?;
    let Value::Object(_) = &record else {
        return Err("event line is not a JSON object".to_string());
    };
    if is_eventloom_v1_record(&record) {
        parse_eventloom_v1(&record, seq_hint)
    } else {
        parse_legacy(&record)
    }
}

fn is_eventloom_v1_record(record: &Value) -> bool {
    let Some(map) = record.as_object() else {
        return false;
    };
    [
        "id",
        "type",
        "actorId",
        "threadId",
        "timestamp",
        "payload",
        "integrity",
    ]
    .iter()
    .all(|k| map.contains_key(*k))
}

fn parse_eventloom_v1(record: &Value, seq_hint: Option<u64>) -> Result<Event, String> {
    let integrity = record
        .get("integrity")
        .and_then(Value::as_object)
        .ok_or("Eventloom v1 event is missing integrity metadata")?;
    let payload = record
        .get("payload")
        .and_then(Value::as_object)
        .ok_or("Eventloom v1 event payload must be an object")?;
    let mut payload = payload.clone();
    let security = payload
        .remove(ZAXY_SECURITY_PAYLOAD_KEY)
        .and_then(|v| parse_security(&v));
    let id = record.get("id").and_then(Value::as_str).map(str::to_string);
    let seq = id
        .as_deref()
        .and_then(seq_from_v1_id)
        .or(seq_hint)
        .ok_or("Eventloom v1 event requires a sequence hint or Zaxy event id")?;
    Ok(Event {
        seq,
        timestamp: str_field(record, "timestamp")?,
        event_type: str_field(record, "type")?,
        actor: str_field(record, "actorId")?,
        thread: str_field(record, "threadId")?,
        payload: Value::Object(payload),
        security,
        prev_hash: strip_optional(integrity.get("previousHash")),
        hash: strip_optional(integrity.get("hash")).ok_or("Eventloom v1 event missing hash")?,
        id,
        parent_event_id: record
            .get("parentEventId")
            .and_then(Value::as_str)
            .map(str::to_string),
        caused_by: str_array(record.get("causedBy")),
        envelope_version: "eventloom.v1".to_string(),
    })
}

fn parse_legacy(record: &Value) -> Result<Event, String> {
    let seq = record
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or("legacy event missing seq")?;
    Ok(Event {
        seq,
        timestamp: str_field(record, "timestamp")?,
        event_type: str_field(record, "type")?,
        actor: str_field(record, "actor")?,
        thread: record
            .get("thread")
            .and_then(Value::as_str)
            .unwrap_or("default")
            .to_string(),
        payload: record
            .get("payload")
            .cloned()
            .unwrap_or(Value::Object(Map::new())),
        security: record.get("security").and_then(parse_security),
        prev_hash: record
            .get("prev_hash")
            .and_then(Value::as_str)
            .map(str::to_string),
        hash: str_field(record, "hash")?,
        id: record.get("id").and_then(Value::as_str).map(str::to_string),
        parent_event_id: record
            .get("parent_event_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        caused_by: str_array(record.get("caused_by")),
        envelope_version: record
            .get("envelope_version")
            .and_then(Value::as_str)
            .unwrap_or("zaxy.legacy")
            .to_string(),
    })
}

fn parse_security(value: &Value) -> Option<EventSecurity> {
    let map = value.as_object()?;
    Some(EventSecurity {
        sensitivity: map
            .get("sensitivity")
            .and_then(Value::as_str)
            .unwrap_or("public")
            .to_string(),
        redacted_paths: str_array(map.get("redacted_paths")),
    })
}

fn str_field(record: &Value, key: &str) -> Result<String, String> {
    record
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| format!("event missing string field `{key}`"))
}

fn str_array(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn seq_from_v1_id(id: &str) -> Option<u64> {
    V1_ID_RE.captures(id)?.get(1)?.as_str().parse().ok()
}

/// The v1 event id: `evt_zaxy_<seq:012>_<sha256(seed)[:16]>` where the seed is
/// the canonical `{actor,seq,timestamp,type}`.
fn v1_event_id(seq: u64, event_type: &str, actor: &str, timestamp: &str) -> String {
    let mut seed = Map::new();
    seed.insert("actor".to_string(), Value::String(actor.to_string()));
    seed.insert("seq".to_string(), Value::from(seq));
    seed.insert(
        "timestamp".to_string(),
        Value::String(timestamp.to_string()),
    );
    seed.insert("type".to_string(), Value::String(event_type.to_string()));
    let digest = sha256_hex(canonical_json(&Value::Object(seed)).as_bytes());
    format!("evt_zaxy_{seq:012}_{}", &digest[..16])
}

/// The v1 hash: `sha256:` + `sha256(canonical({"event": unsigned, "previousHash": prev}))`.
fn v1_hash(unsigned: &Value, previous_hash: Option<&str>) -> String {
    let mut obj = Map::new();
    obj.insert("event".to_string(), unsigned.clone());
    obj.insert(
        "previousHash".to_string(),
        previous_hash.map_or(Value::Null, |s| Value::String(s.to_string())),
    );
    format!(
        "sha256:{}",
        sha256_hex(canonical_json(&Value::Object(obj)).as_bytes())
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

fn strip_sha256_prefix(value: &str) -> String {
    value.strip_prefix("sha256:").unwrap_or(value).to_string()
}

fn strip_optional(value: Option<&Value>) -> Option<String> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(strip_sha256_prefix(s)),
        Some(_) => None,
    }
}

fn with_sha256_prefix(value: Option<&str>) -> Option<String> {
    value.map(|v| {
        if v.len() == 71 && v.starts_with("sha256:") {
            v.to_string()
        } else {
            format!("sha256:{v}")
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn build(seq: u64, prev: Option<String>, et: &str, v1: bool) -> Event {
        build_event(
            seq,
            prev,
            et.to_string(),
            "ainix-agent".to_string(),
            &json!({"summary": "scoped crate", "u": "caf\u{e9}"}),
            "memory".to_string(),
            "2026-06-22T06:46:06.679384Z".to_string(),
            v1,
        )
    }

    #[test]
    fn v1_event_round_trips_through_jsonl_and_verifies() {
        let ev = build(1, None, "decision.made", true);
        assert_eq!(ev.envelope_version, "eventloom.v1");
        assert!(ev.verify());
        let line = ev.to_jsonl_line();
        let parsed = parse_line(&line, None).unwrap();
        assert!(parsed.verify());
        assert_eq!(parsed.hash, ev.hash);
        assert_eq!(parsed.seq, 1);
        assert_eq!(parsed.id, ev.id);
        assert_eq!(parsed.citation(), ev.citation());
    }

    #[test]
    fn legacy_event_round_trips_and_verifies() {
        let ev = build(1, None, "finding", false); // bare type → legacy
        assert_eq!(ev.envelope_version, "zaxy.legacy");
        assert!(ev.verify());
        let parsed = parse_line(&ev.to_jsonl_line(), None).unwrap();
        assert!(parsed.verify());
        assert_eq!(parsed.hash, ev.hash);
    }

    #[test]
    fn chain_links_and_verifies() {
        let e1 = build(1, None, "decision.made", true);
        let e2 = build(2, Some(e1.hash.clone()), "finding.recorded", true);
        let report = verify_event_chain(&[e1.clone(), e2], 1, None);
        assert!(report.ok, "{report:?}");
    }

    #[test]
    fn tamper_breaks_verification() {
        let mut ev = build(1, None, "decision.made", true);
        ev.payload = json!({"summary": "TAMPERED"});
        assert!(!ev.verify());
    }

    #[test]
    fn should_write_v1_requires_dotted_type_and_v1_tail() {
        assert!(should_write_v1(None, "decision.made"));
        assert!(!should_write_v1(None, "finding")); // bare → legacy
        let legacy_tail = json!({"seq": 1, "type": "x", "hash": "ab"});
        assert!(!should_write_v1(Some(&legacy_tail), "decision.made")); // legacy tail stays legacy
    }

    #[test]
    fn citation_format() {
        let ev = build(7, None, "decision.made", true);
        assert_eq!(
            ev.citation(),
            format!("eventloom://memory/events/7#{}", &ev.hash[..12])
        );
    }
}
