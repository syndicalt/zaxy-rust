//! `zaxy-memory append` — a drop-in twin of `zaxy memory append`, useful for
//! golden parity checks and for any caller that prefers a subprocess. Same
//! flags, same `--json` schema (`{citation, event_id, event_type, hash, seq,
//! session_id}`, sorted keys), same non-zero exit + stderr on failure.
//!
//! In-process callers should depend on the library (`zaxy_memory::append`)
//! instead — that is the whole point of the crate.

use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::{Value, json};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let mut iter = args.iter();
    let command = iter.next().map(String::as_str);
    if command != Some("append") {
        return Err(usage());
    }

    let mut event_type: Option<String> = None;
    let mut actor: Option<String> = None;
    let mut payload_json: Option<String> = None;
    let mut payload_file: Option<PathBuf> = None;
    let mut eventloom_path = PathBuf::from(".eventloom");
    let mut session_id = String::from("default");
    let mut json_output = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--actor" => actor = Some(value(&mut iter, "--actor")?),
            "--payload-json" => payload_json = Some(value(&mut iter, "--payload-json")?),
            "--payload-file" => {
                payload_file = Some(PathBuf::from(value(&mut iter, "--payload-file")?))
            }
            "--eventloom-path" => {
                eventloom_path = PathBuf::from(value(&mut iter, "--eventloom-path")?)
            }
            "--session-id" => session_id = value(&mut iter, "--session-id")?,
            "--json" => json_output = true,
            other if other.starts_with("--") => return Err(format!("unknown flag: {other}")),
            other => {
                if event_type.is_some() {
                    return Err(format!("unexpected argument: {other}"));
                }
                event_type = Some(other.to_string());
            }
        }
    }

    let event_type = event_type.ok_or_else(|| "missing EVENT_TYPE argument".to_string())?;
    let actor = actor.ok_or_else(|| "missing required --actor".to_string())?;
    let payload = resolve_payload(payload_json, payload_file)?;

    let outcome = zaxy_memory::append(&eventloom_path, &session_id, &event_type, &actor, &payload)
        .map_err(|e| format!("zaxy memory append failed: {e}"))?;

    if json_output {
        let record = json!({
            "seq": outcome.seq,
            "hash": outcome.hash,
            "event_id": outcome.event_id,
            "session_id": outcome.session_id,
            "event_type": outcome.event_type,
            "citation": outcome.citation,
        });
        // sort_keys=True parity with Zaxy's CLI.
        println!("{}", zaxy_memory::canonical_json(&record));
    } else {
        println!("Recorded {} seq={}", outcome.event_type, outcome.seq);
    }
    Ok(())
}

fn value<'a>(iter: &mut impl Iterator<Item = &'a String>, flag: &str) -> Result<String, String> {
    iter.next()
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn resolve_payload(
    payload_json: Option<String>,
    payload_file: Option<PathBuf>,
) -> Result<Value, String> {
    let raw = match (payload_json, payload_file) {
        (Some(_), Some(_)) => {
            return Err("pass at most one of --payload-json / --payload-file".to_string());
        }
        (Some(text), None) => text,
        (None, Some(path)) => std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read --payload-file {}: {e}", path.display()))?,
        (None, None) => "{}".to_string(),
    };
    let value: Value =
        serde_json::from_str(&raw).map_err(|e| format!("payload is not valid JSON: {e}"))?;
    if !value.is_object() {
        return Err("payload must be a JSON object".to_string());
    }
    Ok(value)
}

fn usage() -> String {
    "usage: zaxy-memory append <EVENT_TYPE> --actor <ACTOR> \
     [--payload-json <JSON> | --payload-file <PATH>] \
     [--eventloom-path <DIR>] [--session-id <ID>] [--json]"
        .to_string()
}
