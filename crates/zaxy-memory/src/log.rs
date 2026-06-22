//! Append-only JSONL event log, cross-process-safe via `flock(2)` advisory
//! locks — the same primitive `zaxy.event.EventLog` uses (`fcntl.flock`), so a
//! crate writer and a concurrent `zaxy` CLI serialize correctly against the
//! same file. Ported from `EventLog.append_many` / `read_all`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::event::{Event, build_event, parse_line, should_write_v1};
use crate::time::now_iso8601_utc;

/// An append-only event log backed by one JSONL file.
pub struct EventLog {
    path: PathBuf,
}

/// RAII advisory whole-file lock, released on drop.
struct FlockGuard {
    fd: std::os::unix::io::RawFd,
}

impl FlockGuard {
    fn acquire(file: &File, exclusive: bool) -> std::io::Result<Self> {
        let fd = file.as_raw_fd();
        let op = if exclusive {
            libc::LOCK_EX
        } else {
            libc::LOCK_SH
        };
        // SAFETY: `fd` is a valid descriptor owned by `file`, which outlives the
        // call; `flock` only records an advisory lock against it.
        let rc = unsafe { libc::flock(fd, op) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd })
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        // SAFETY: we acquired this lock and the descriptor is still open (the
        // owning `File` is dropped only after this guard).
        unsafe {
            libc::flock(self.fd, libc::LOCK_UN);
        }
    }
}

impl EventLog {
    /// Open (lazily) the log at `path`, creating parent directories.
    pub fn new(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(Self { path })
    }

    /// Path to the backing file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one event, computing its sequence and hash chain from the locked
    /// file tail. The exclusive lock spans the read-tail/seal/write so a
    /// concurrent writer can never make the precomputed `prev_hash` stale.
    pub fn append(
        &self,
        event_type: &str,
        actor: &str,
        payload: &Value,
        thread: &str,
        timestamp: Option<String>,
    ) -> std::io::Result<Event> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&self.path)?;
        let _guard = FlockGuard::acquire(&file, true)?;

        file.seek(SeekFrom::Start(0))?;
        let mut content = String::new();
        file.read_to_string(&mut content)?;

        let last_line = content.lines().rev().find(|line| !line.trim().is_empty());
        let (seq, prev_hash, last_record) = match last_line {
            Some(line) => {
                let last = parse_line(line.trim(), None).map_err(invalid_data)?;
                let record: Value = serde_json::from_str(line.trim()).map_err(invalid_data)?;
                (last.seq + 1, Some(last.hash), Some(record))
            }
            None => (1, None, None),
        };

        let write_v1 = should_write_v1(last_record.as_ref(), event_type);
        let ts = timestamp.unwrap_or_else(now_iso8601_utc);
        let event = build_event(
            seq,
            prev_hash,
            event_type.to_string(),
            actor.to_string(),
            payload,
            thread.to_string(),
            ts,
            write_v1,
        );

        let mut line = event.to_jsonl_line();
        line.push('\n');
        file.seek(SeekFrom::End(0))?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        file.sync_all()?;

        Ok(event)
    }

    /// Read and parse every event under a shared lock.
    pub fn read_all(&self) -> std::io::Result<Vec<Event>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let mut file = File::open(&self.path)?;
        let _guard = FlockGuard::acquire(&file, false)?;
        let mut content = String::new();
        file.read_to_string(&mut content)?;

        let mut events = Vec::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let hint = (events.len() + 1) as u64;
            events.push(parse_line(line, Some(hint)).map_err(invalid_data)?);
        }
        Ok(events)
    }
}

fn invalid_data<E: std::fmt::Display>(err: E) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::verify_event_chain;
    use serde_json::json;

    fn tmp_dir() -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "zaxy-memory-test-{}-{}",
            std::process::id(),
            nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn nanos() -> u128 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    }

    #[test]
    fn append_builds_a_verifiable_chain() {
        let dir = tmp_dir();
        let log = EventLog::new(dir.join("memory.jsonl")).unwrap();
        let e1 = log
            .append(
                "decision.made",
                "ainix-agent",
                &json!({"summary": "a"}),
                "memory",
                None,
            )
            .unwrap();
        let e2 = log
            .append(
                "finding.recorded",
                "ainix-agent",
                &json!({"summary": "b"}),
                "memory",
                None,
            )
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e2.prev_hash.as_deref(), Some(e1.hash.as_str()));

        let events = log.read_all().unwrap();
        assert_eq!(events.len(), 2);
        let report = verify_event_chain(&events, 1, None);
        assert!(report.ok, "{report:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn empty_log_reads_empty() {
        let dir = tmp_dir();
        let log = EventLog::new(dir.join("memory.jsonl")).unwrap();
        assert!(log.read_all().unwrap().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
