# zaxy-rust

A Rust home for the parts of [Zaxy](../zaxy) that want to be in-process, fast,
and trivially sandbox-contained. Today that is one crate.

## `zaxy-memory`

A faithful Rust **twin of Zaxy's Eventloom append / event-chain core**. It seals
typed events into hash-chained, cross-process-safe JSONL logs whose bytes any
Zaxy reader — `zaxy memory checkout`, integrity verification, the visualizer —
accepts unchanged.

### Scope (and the deliberate non-goal)

| Path | Owner | Why |
| --- | --- | --- |
| **append / event chain** | this crate | small, stable, deterministic; the write hot path. Worth owning in-process. |
| **cited checkout / synthesis** | Zaxy (Python) | depends on an ML embedding model (`sentence-transformers`) + a large, actively-evolving synthesis layer. Porting would fork a moving target and rot. Read through Zaxy. |

This split is the point: the writer comes home to Rust (no per-call subprocess,
no Python on the hot path, capability-contained by construction), while the
reader stays with the engine that still develops it.

### Parity contract

An event seals as `sha256(canonical_json(<hash input>))`, and a Zaxy reader
verifies by recomputing from the *stored* bytes. The two agree because
`canonical_json` reproduces CPython's
`json.dumps(obj, sort_keys=True, separators=(",", ":"))` (default
`ensure_ascii=True`) byte-for-byte — sorted keys, compact separators, `\uXXXX`
escaping with surrogate pairs. Both on-disk envelopes are implemented:
`zaxy.legacy` (flat) and `eventloom.v1` (`id`/`integrity`, dotted types).

The golden suite (`crates/zaxy-memory/tests/golden.rs`) proves it against a live
Zaxy: canonical byte-parity vs CPython, Zaxy's own verifier accepting
crate-written chains, crate ⇄ `zaxy` CLI writes interleaving into one valid
chain, and `zaxy memory checkout` reading crate-written events. (They no-op when
Zaxy isn't installed; never mocked.)

### Use

```rust
let outcome = zaxy_memory::append(
    eventloom_dir,            // <root>/ws/<workspace_id>
    "memory",                 // session/thread
    "decision.made",          // dotted type → eventloom.v1
    "ainix-agent",            // actor
    &serde_json::json!({ "summary": "use a scoped append-core crate" }),
)?;
// outcome.citation == "eventloom://memory/events/1#<hash[:12]>"
```

A drop-in CLI twin (`zaxy-memory append … --json`) exists for golden checks and
subprocess callers, but in-process callers should use the library.
