# membus-agent-registry

A thin, typed Rust agent lifecycle registry library and event-driven OS kernel
process watcher built directly on `membus` v2.

## Design

`membus-agent-registry` eliminates any standalone proxy daemon, in-memory view
cache, subscription table, or 20 ms polling loop. Callers talk directly to a
`membus` v2 server through [`AgentRegistryV2`]:

- **Atomic KV + Secondary Indexes (`commit_indexed_tx`):** Each agent is stored
  as a typed JSON [`AgentRecord`] at `agent/<hex_id>` with optimistic
  `VersionGuard` compare-and-swap and declarative ordered secondary indexes
  maintained atomically in RocksDB:
  - `idx_ord("by_pid")`: `(pid_be, creation_be, id)` for O(log N) process lookups.
  - `idx_ord("by_state")`: `(state, id)` for O(log N) paginated listings and state counts.
  - `idx_ord("by_tag")`: `(tag_key, tag_value, id)` for O(log N) tag queries.
- **Consistent Paginated Reads (`open_snapshot`):** Multi-page queries and counts
  execute against a server-pinned RocksDB MVCC snapshot (`AgentSnapshot`),
  requiring zero client-side RAM cache.
- **Live Push Updates (`SignalBroker`):** `AgentRegistryV2::subscribe` wraps
  `subscribe_each_change` on the `agent/` prefix. When a subscriber falls behind
  a trimmed log horizon or across a server restart, `AgentSubscription::next_event`
  returns `RegistryError::Gap`, and `AgentSubscription::resync_from_snapshot`
  atomically rebuilds state from a pinned snapshot and resumes streaming.
- **Liveness & Singleton Fencing (`LeaseManager`):** `acquire_lease`,
  `renew_lease`, `release_lease`, `inspect_lease` (returning token-free
  `LeaseInfo`), and `register_host_fenced` / `register_launcher_fenced` enforce
  monotonic lease-generation fencing across `CF_LEASE` and `CF_KV` inside the
  same atomic `commit_indexed_tx`.
- **Event-Driven Kernel Process Watcher (`ProcessWatcher`):** On Windows, opens
  exact process identities with `OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION)`
  and `GetProcessTimes` (anti-PID-reuse), shares one kernel handle per
  `(pid, creation_filetime)` across all attached agents inside bounded watcher
  shards, blocks natively in `WaitForMultipleObjects` with an auto-reset wake
  event (zero busy-polling), closes handles immediately on exit or shutdown, and
  publishes `kernel-down` via `commit_indexed_tx`. Inaccessible processes never
  produce false down transitions.

## Layout

- `src/lib.rs` — public facade re-exporting `AgentRegistryV2`, `AgentSnapshot`,
  `AgentSubscription`, `ProcessWatcher`, and typed domain models.
- `src/types.rs` — `AgentRecord`, `RegistrationEntry`, `ProcessIdentity`,
  validation rules, and ordered secondary-index key encoders.
- `src/registry.rs` — `AgentRegistryV2`, `AgentSnapshot`, and `AgentSubscription`.
- `src/platform.rs` — slim Win32 kernel process handle, `GetProcessTimes`, and
  blocking `WaitForMultipleObjects` primitives (with safe non-Windows fallback).
- `src/watcher.rs` — bounded sharded `ProcessWatcher` publishing `kernel-down`.
- `src/main.rs` — thin CLI client connecting directly to a `membus` v2 endpoint.
- `tests/v2_integration.rs` — self-contained integration suite against an
  ephemeral in-process `membus` v2 server.

## Verification

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --no-fail-fast
```
