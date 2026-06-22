//! Canonical JSON serialization, byte-for-byte compatible with CPython's
//! `json.dumps(obj, sort_keys=True, separators=(",", ":"))` under the default
//! `ensure_ascii=True`.
//!
//! This is the single load-bearing parity surface of the crate: an event's
//! hash is `sha256(canonical_json(<hash input>))`, and a Zaxy reader verifies a
//! crate-written event by recomputing the hash from the *stored* content. The
//! two only agree if this function reproduces Python's encoder exactly, so the
//! rules below mirror `json.encoder` precisely:
//!
//! * object keys sorted ascending by Unicode code point — identical to Rust's
//!   `str` ordering, which compares by UTF-8 bytes (UTF-8 preserves code-point
//!   order), so a plain sort matches;
//! * compact separators `,` and `:` (no spaces);
//! * `ensure_ascii`: every code point outside `0x20..=0x7e` (plus `"` and `\`)
//!   is escaped — short escapes for `\b \t \n \f \r \" \\`, `\u00xx` for the
//!   remaining C0 controls, `\uXXXX` (lowercase) for the rest of the BMP, and a
//!   UTF-16 surrogate pair for astral code points.
//!
//! Numbers: integers render identically to Python (`serde_json` and CPython
//! both emit the shortest decimal form for `i64`/`u64`). Floats are a known
//! divergence (CPython uses `repr`, here we defer to `serde_json`'s shortest
//! round-trip, which differs on exponent spelling) — the append API keeps its
//! own payloads integer/string only, and the divergence never affects chain
//! integrity because each event self-seals from its own stored bytes.

use serde_json::Value;

/// Serialize `value` exactly as CPython's
/// `json.dumps(value, sort_keys=True, separators=(",", ":"))` would.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // Sort keys by code point (== Rust &str ordering) to match sort_keys=True.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(key, out);
                out.push(':');
                write_value(&map[*key], out);
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{09}' => out.push_str("\\t"),
            '\u{0a}' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\u{0d}' => out.push_str("\\r"),
            _ => {
                let c = ch as u32;
                if (0x20..=0x7e).contains(&c) {
                    out.push(ch);
                } else if c <= 0xffff {
                    push_u_escape(c, out);
                } else {
                    // Astral plane → UTF-16 surrogate pair, both halves lowercase.
                    let v = c - 0x1_0000;
                    let hi = 0xd800 + (v >> 10);
                    let lo = 0xdc00 + (v & 0x3ff);
                    push_u_escape(hi, out);
                    push_u_escape(lo, out);
                }
            }
        }
    }
    out.push('"');
}

fn push_u_escape(code: u32, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push_str("\\u");
    out.push(HEX[((code >> 12) & 0xf) as usize] as char);
    out.push(HEX[((code >> 8) & 0xf) as usize] as char);
    out.push(HEX[((code >> 4) & 0xf) as usize] as char);
    out.push(HEX[(code & 0xf) as usize] as char);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sorts_keys_and_strips_whitespace() {
        let v = json!({"b": 1, "a": 2, "nested": {"z": 1, "y": 2}});
        assert_eq!(
            canonical_json(&v),
            r#"{"a":2,"b":1,"nested":{"y":2,"z":1}}"#
        );
    }

    #[test]
    fn ensure_ascii_escapes_non_ascii_and_controls() {
        // café→δ plus a tab and a newline.
        let v = json!({"s": "caf\u{e9}\u{2192}\u{3b4}\t\n"});
        assert_eq!(canonical_json(&v), r#"{"s":"caf\u00e9\u2192\u03b4\t\n"}"#);
    }

    #[test]
    fn astral_uses_surrogate_pair() {
        let v = json!({"e": "\u{1f600}"}); // 😀
        assert_eq!(canonical_json(&v), r#"{"e":"\ud83d\ude00"}"#);
    }

    #[test]
    fn escapes_quote_and_backslash_not_slash() {
        let v = json!({"x": "a\"b\\c/d"});
        assert_eq!(canonical_json(&v), r#"{"x":"a\"b\\c/d"}"#);
    }

    #[test]
    fn integers_and_keywords() {
        let v = json!({"n": -5, "b": true, "z": null, "arr": [1, 2, 3]});
        assert_eq!(
            canonical_json(&v),
            r#"{"arr":[1,2,3],"b":true,"n":-5,"z":null}"#
        );
    }
}
