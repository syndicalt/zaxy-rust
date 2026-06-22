//! Golden parity tests against a live Zaxy install. These are the load-bearing
//! correctness proof: they confirm the crate's canonical encoding is byte-equal
//! to CPython's, that Zaxy's own verifier accepts crate-written chains, that
//! crate and `zaxy` CLI writes interleave into one valid chain, and that `zaxy
//! memory checkout` reads crate-written events.
//!
//! They run only when the relevant external tool is present (a CPython for the
//! canonical check, a Zaxy-importing CPython + the `zaxy` CLI for the rest);
//! otherwise they no-op so a checkout without Zaxy stays green. With Zaxy
//! installed they execute for real — never mocked.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

/// Zaxy's embedded projection takes a process-global single-owner lock, so two
/// concurrent `zaxy` subprocesses (across parallel test threads) contend. The
/// tests that drive the `zaxy` CLI take this mutex to run serially; the crate's
/// own in-process appends need no such guard.
static ZAXY_SERIAL: std::sync::LazyLock<std::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(()));

/// A CPython interpreter (`json` is stdlib, so any python3 works).
fn python3() -> Option<String> {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return Some(candidate.to_string());
        }
    }
    None
}

/// A CPython that can `import zaxy`.
fn zaxy_python() -> Option<String> {
    let candidates = [
        "python3".to_string(),
        format!(
            "{}/miniconda3/bin/python3",
            std::env::var("HOME").unwrap_or_default()
        ),
    ];
    for candidate in candidates {
        let ok = Command::new(&candidate)
            .args(["-c", "import zaxy.event"])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return Some(candidate);
        }
    }
    None
}

fn zaxy_cli() -> Option<()> {
    Command::new("zaxy")
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|_| ())
}

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("zaxy-golden-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// What CPython produces for `json.dumps(json.loads(<input>), sort_keys=True, separators=(",",":"))`.
fn python_canonical(py: &str, value: &Value) -> String {
    let input = serde_json::to_string(value).unwrap();
    let out = Command::new(py)
        .args([
            "-c",
            "import sys,json;print(json.dumps(json.loads(sys.stdin.read()),sort_keys=True,separators=(',',':')),end='')",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            child.stdin.take().unwrap().write_all(input.as_bytes())?;
            child.wait_with_output()
        })
        .expect("python canonical run");
    assert!(
        out.status.success(),
        "python failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn canonical_json_matches_cpython_byte_for_byte() {
    let Some(py) = python3() else {
        eprintln!("skip: no python3");
        return;
    };
    let cases = vec![
        json!({"b": 1, "a": 2, "z": {"m": 3, "k": 4}}),
        json!({"unicode": "caf\u{e9}\u{2192}\u{3b4}", "emoji": "\u{1f600}"}),
        json!({"ctl": "tab\there\nnewline\rcr\u{0}\u{1f}", "quote": "a\"b\\c/d"}),
        json!({"nums": [-5, 0, 42, 1000000], "bool": true, "nil": null}),
        json!({"nested": {"arr": [{"y": 1, "x": 2}, {"b": [3, 2, 1]}]}}),
        json!({"empty_obj": {}, "empty_arr": [], "empty_str": ""}),
        json!({"\u{e9}key": "accented key", "z": 1, "a": 2}),
    ];
    for case in cases {
        let rust = zaxy_memory::canonical_json(&case);
        let python = python_canonical(&py, &case);
        assert_eq!(rust, python, "canonical mismatch for {case}");
    }
}

/// Verify a JSONL chain with Zaxy's own `EventLog.verify()`.
fn zaxy_verify(py: &str, jsonl: &Path) -> (bool, i64) {
    let code = format!(
        "import json;from zaxy.event import EventLog;r=EventLog({:?}).verify();print(json.dumps({{'ok':r.ok,'n':r.total_events,'reason':r.broken_reason}}))",
        jsonl.to_string_lossy()
    );
    let out = Command::new(py)
        .args(["-c", &code])
        .output()
        .expect("zaxy verify run");
    assert!(
        out.status.success(),
        "zaxy verify failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("verify json");
    (
        parsed["ok"].as_bool().unwrap_or(false),
        parsed["n"].as_i64().unwrap_or(0),
    )
}

#[test]
fn zaxy_verifies_a_crate_written_chain() {
    let Some(py) = zaxy_python() else {
        eprintln!("skip: no zaxy-importing python");
        return;
    };
    let dir = unique_dir("crate-chain");
    for i in 1..=4 {
        zaxy_memory::append(
            &dir,
            "memory",
            "decision.made",
            "ainix-agent",
            &json!({"summary": format!("step {i}"), "u": "caf\u{e9}\u{2192}", "n": i}),
        )
        .unwrap();
    }
    let (ok, n) = zaxy_verify(&py, &dir.join("memory.jsonl"));
    assert!(ok, "Zaxy rejected the crate-written chain");
    assert_eq!(n, 4);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn crate_and_zaxy_writes_interleave_into_one_valid_chain() {
    let (Some(py), Some(())) = (zaxy_python(), zaxy_cli()) else {
        eprintln!("skip: need zaxy CLI + zaxy-importing python");
        return;
    };
    let _serial = ZAXY_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = unique_dir("interleave");
    let dir_s = dir.to_string_lossy().to_string();

    // 1: Zaxy CLI writes the genesis event (v1, dotted type).
    let status = Command::new("zaxy")
        .args([
            "memory",
            "append",
            "decision.made",
            "--actor",
            "zaxy-cli",
            "--payload-json",
            "{\"k\":1}",
        ])
        .args([
            "--eventloom-path",
            &dir_s,
            "--session-id",
            "memory",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "zaxy append 1: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    // 2: the crate chains off Zaxy's tail.
    let e2 = zaxy_memory::append(
        &dir,
        "memory",
        "finding.recorded",
        "crate",
        &json!({"k": 2}),
    )
    .unwrap();
    assert_eq!(e2.seq, 2);

    // 3: Zaxy CLI chains off the crate's tail.
    let status = Command::new("zaxy")
        .args([
            "memory",
            "append",
            "verification.recorded",
            "--actor",
            "zaxy-cli",
            "--payload-json",
            "{\"k\":3}",
        ])
        .args([
            "--eventloom-path",
            &dir_s,
            "--session-id",
            "memory",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "zaxy append 3: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    // The full bidirectionally-interleaved chain verifies under Zaxy.
    let (ok, n) = zaxy_verify(&py, &dir.join("memory.jsonl"));
    assert!(ok, "interleaved chain failed Zaxy verification");
    assert_eq!(n, 3);

    // And the crate reads the whole chain back and self-verifies it too.
    let events = zaxy_memory::read_all(&dir, "memory").unwrap();
    assert_eq!(events.len(), 3);
    assert!(zaxy_memory::verify_event_chain(&events, 1, None).ok);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn zaxy_checkout_reads_a_crate_written_event() {
    let Some(()) = zaxy_cli() else {
        eprintln!("skip: no zaxy CLI");
        return;
    };
    let _serial = ZAXY_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = unique_dir("checkout");
    zaxy_memory::append(
        &dir,
        "memory",
        "finding.recorded",
        "ainix-agent",
        &json!({"content": "the kernel egress test passed on the second run", "topic": "egress"}),
    )
    .unwrap();

    let out = Command::new("zaxy")
        .args(["memory", "checkout", "did the egress test pass"])
        .args([
            "--eventloom-path",
            &dir.to_string_lossy(),
            "--session-id",
            "memory",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "zaxy checkout: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let packet: Value = serde_json::from_slice(&out.stdout).expect("checkout json");
    let facts = packet["current_facts"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    assert!(
        facts > 0,
        "checkout returned no facts for a crate-written event: {packet}"
    );
    std::fs::remove_dir_all(&dir).ok();
}
