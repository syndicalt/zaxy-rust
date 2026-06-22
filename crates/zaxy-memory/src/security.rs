//! Payload redaction and sensitivity classification — a faithful port of
//! `zaxy.security.secure_payload` (and the metadata validators) so a
//! crate-sealed event carries the same `security` block and redacted payload
//! that Zaxy's own pipeline would have produced for the same input.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_EVENT_TEXT_LENGTH: usize = 256;
const REDACTED_VALUE: &str = "[REDACTED]";

/// `^[A-Za-z0-9_.-]{1,128}$` — Zaxy's `SESSION_ID_PATTERN`.
static SESSION_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]{1,128}$").expect("valid session-id regex"));

/// Case-insensitive substring match for secret-bearing keys (Zaxy's
/// `SECRET_KEY_PATTERN`, applied with `.search`).
static SECRET_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(api[_-]?key|authorization|bearer|cookie|credential|password|private[_-]?key|secret|token)",
    )
    .expect("valid secret-key regex")
});

/// Secret-shaped *values* (Zaxy's `SECRET_VALUE_PATTERNS`).
static SECRET_VALUE_RES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"\bsk-[A-Za-z0-9_-]{8,}\b",
        r"\bpypi-[A-Za-z0-9_-]{20,}\b",
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
    ]
    .iter()
    .map(|p| Regex::new(p).expect("valid secret-value regex"))
    .collect()
});

/// Keys that contain the substring "token" but are non-secret token *metrics*
/// (Zaxy's `NON_SECRET_TOKEN_METRIC_KEYS`).
static NON_SECRET_TOKEN_METRIC_KEYS: &[&str] = &[
    "answer_at_5_per_1k_injected_tokens",
    "answer_at_5_per_1k_returned_tokens",
    "completion_tokens",
    "facts_per_1k_prompt_tokens",
    "mean_injected_tokens",
    "mean_returned_tokens",
    "prompt_tokens",
    "quality_per_1k_injected_tokens",
    "quality_per_1k_returned_tokens",
    "token_efficiency",
    "total_tokens",
];

/// A redacted payload plus its durable security classification.
#[derive(Debug, Clone)]
pub struct SecuredPayload {
    pub payload: Value,
    pub sensitivity: String,
    pub redacted_paths: Vec<String>,
}

/// Validation failures for event metadata / payload, mirroring the `ValueError`
/// surfaces of `zaxy.security`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    EventText { field: String, reason: String },
    Payload(String),
    SessionId(String),
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ValidationError::EventText { field, reason } => write!(f, "{field} {reason}"),
            ValidationError::Payload(reason) => write!(f, "{reason}"),
            ValidationError::SessionId(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for ValidationError {}

/// Validate bounded event metadata text (event type, actor): non-empty after
/// trimming and at most 256 chars. Returns the trimmed value.
pub fn validate_event_text(value: &str, field: &str) -> Result<String, ValidationError> {
    let text = value.trim();
    if text.is_empty() {
        return Err(ValidationError::EventText {
            field: field.to_string(),
            reason: "must be a non-empty string".to_string(),
        });
    }
    // Match Python's `len(text)` (Unicode scalar count), not byte length.
    if text.chars().count() > MAX_EVENT_TEXT_LENGTH {
        return Err(ValidationError::EventText {
            field: field.to_string(),
            reason: format!("exceeds {MAX_EVENT_TEXT_LENGTH} characters"),
        });
    }
    Ok(text.to_string())
}

/// `^[A-Za-z0-9_.-]{1,128}$`. Returns the id unchanged when valid.
pub fn validate_session_id(session_id: &str) -> Result<String, ValidationError> {
    if SESSION_ID_RE.is_match(session_id) {
        Ok(session_id.to_string())
    } else {
        Err(ValidationError::SessionId(
            "Invalid session_id: use 1-128 ASCII letters, digits, '.', '_', or '-'".to_string(),
        ))
    }
}

/// Validate that a payload is a JSON object whose compact encoding is within the
/// 1 MiB bound. Returns the object (cloned) on success.
pub fn validate_payload(payload: &Value) -> Result<Map<String, Value>, ValidationError> {
    let obj = payload
        .as_object()
        .ok_or_else(|| ValidationError::Payload("payload must be a JSON object".to_string()))?;
    let encoded = serde_json::to_vec(payload)
        .map_err(|_| ValidationError::Payload("payload must be JSON serializable".to_string()))?;
    if encoded.len() > MAX_PAYLOAD_BYTES {
        return Err(ValidationError::Payload(format!(
            "payload exceeds {MAX_PAYLOAD_BYTES} bytes"
        )));
    }
    Ok(obj.clone())
}

/// Return a redacted copy of `payload` and its sensitivity classification.
/// `restricted` when anything was redacted, otherwise `public`.
pub fn secure_payload(payload: &Value) -> SecuredPayload {
    let (safe, paths) = redact_value(payload, "");
    let payload = match safe {
        Value::Object(_) => safe,
        _ => Value::Object(Map::new()),
    };
    SecuredPayload {
        sensitivity: if paths.is_empty() {
            "public"
        } else {
            "restricted"
        }
        .to_string(),
        redacted_paths: paths,
        payload,
    }
}

fn redact_value(value: &Value, path: &str) -> (Value, Vec<String>) {
    match value {
        Value::Object(map) => {
            let mut redacted = Map::new();
            let mut paths = Vec::new();
            for (key, child) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if is_secret_key(key) {
                    redacted.insert(key.clone(), Value::String(REDACTED_VALUE.to_string()));
                    paths.push(child_path);
                    continue;
                }
                let (safe_child, child_paths) = redact_value(child, &child_path);
                redacted.insert(key.clone(), safe_child);
                paths.extend(child_paths);
            }
            (Value::Object(redacted), paths)
        }
        Value::Array(items) => {
            let mut redacted = Vec::with_capacity(items.len());
            let mut paths = Vec::new();
            for (index, child) in items.iter().enumerate() {
                let child_path = format!("{path}[{index}]");
                let (safe_child, child_paths) = redact_value(child, &child_path);
                redacted.push(safe_child);
                paths.extend(child_paths);
            }
            (Value::Array(redacted), paths)
        }
        Value::String(s) if looks_like_secret(s) => {
            let p = if path.is_empty() {
                "$".to_string()
            } else {
                path.to_string()
            };
            (Value::String(REDACTED_VALUE.to_string()), vec![p])
        }
        other => (other.clone(), Vec::new()),
    }
}

fn is_secret_key(key: &str) -> bool {
    if NON_SECRET_TOKEN_METRIC_KEYS.contains(&key.to_ascii_lowercase().as_str()) {
        return false;
    }
    SECRET_KEY_RE.is_match(key)
}

fn looks_like_secret(value: &str) -> bool {
    SECRET_VALUE_RES.iter().any(|re| re.is_match(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn clean_payload_is_public_with_no_redactions() {
        let secured = secure_payload(&json!({"summary": "use a scoped crate", "topic": "cutover"}));
        assert_eq!(secured.sensitivity, "public");
        assert!(secured.redacted_paths.is_empty());
        assert_eq!(
            secured.payload,
            json!({"summary": "use a scoped crate", "topic": "cutover"})
        );
    }

    #[test]
    fn secret_key_is_redacted_and_marks_restricted() {
        let secured = secure_payload(&json!({"api_key": "abc123", "note": "fine"}));
        assert_eq!(secured.sensitivity, "restricted");
        assert_eq!(secured.redacted_paths, vec!["api_key".to_string()]);
        assert_eq!(secured.payload["api_key"], json!("[REDACTED]"));
        assert_eq!(secured.payload["note"], json!("fine"));
    }

    #[test]
    fn nested_and_array_paths_are_recorded() {
        let secured =
            secure_payload(&json!({"outer": {"password": "x"}, "list": [{"token": "y"}]}));
        assert_eq!(secured.sensitivity, "restricted");
        assert!(
            secured
                .redacted_paths
                .contains(&"outer.password".to_string())
        );
        assert!(
            secured
                .redacted_paths
                .contains(&"list[0].token".to_string())
        );
    }

    #[test]
    fn secret_shaped_value_in_plain_key_is_redacted() {
        let secured = secure_payload(&json!({"note": "leaked sk-abcdefgh12345 here"}));
        assert_eq!(secured.sensitivity, "restricted");
        assert_eq!(secured.redacted_paths, vec!["note".to_string()]);
        assert_eq!(secured.payload["note"], json!("[REDACTED]"));
    }

    #[test]
    fn token_metric_keys_are_not_redacted() {
        let secured = secure_payload(&json!({"total_tokens": 1234, "prompt_tokens": 56}));
        assert_eq!(secured.sensitivity, "public");
        assert!(secured.redacted_paths.is_empty());
    }

    #[test]
    fn session_id_validation() {
        assert!(validate_session_id("memory").is_ok());
        assert!(validate_session_id("ws.worker-1_2").is_ok());
        assert!(validate_session_id("bad/slash").is_err());
        assert!(validate_session_id("").is_err());
    }

    #[test]
    fn event_text_validation_trims_and_bounds() {
        assert_eq!(
            validate_event_text("  decision.made  ", "event_type").unwrap(),
            "decision.made"
        );
        assert!(validate_event_text("   ", "actor").is_err());
        assert!(validate_event_text(&"x".repeat(257), "event_type").is_err());
    }
}
