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
- **Scoped Coverage on Every Page (`page`, `collect`):** A bounded page is never
  presented as complete coverage. Each `AgentPage` carries its `scope` (for
  example `by_tag:node_id`), `covered_count` (rows delivered by this and earlier
  pages), `total_or_more` (exact when complete, otherwise `covered_count + 1`),
  `truncated`, and an opaque, scope-bound `next_cursor` (`PageCursor`) that resumes
  at the next authorized page. `AgentScope::all_nodes()` / `AgentScope::node(id)`
  page machines; `collect` traverses every page at one pinned snapshot and errors
  rather than stopping early. A cursor replayed against another scope or namespace
  is refused.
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
- **Roster Health & Stale Eviction (`roster_health`, `evict_stale`):** A lease-bound
  agent heartbeats by renewing its fenced session lease with a fixed TTL. One pinned
  snapshot of agent records and `lease_fence/` keys, plus one concurrent inspection
  per distinct session resource, yields a compact `RosterHealth`: active, idle,
  stale and down counts, p95 and maximum heartbeat lag
  (`now - (expires_at_ms - ttl)`), and orphan sessions. An orphan session is a live
  registry-fenced lease that no live record binds and whose holder is not a live
  agent; `node/` machine heartbeats are excluded. `evict_stale` marks stale records
  down with `DownBasis::LeaseLapsed` under per-record CAS. A lapsed generation
  never revives, so a record that re-registered after the snapshot is skipped. The
  CLI exposes both as `roster-health` and `evict-stale`.

## Context locality and Zones of Influence

`AgentRegistryV2` keeps one `AgentLocality` record per live agent at
`locality/<hex_id>`, beside the agent record. The record is bound to the agent's
current generation, so a replacement incarnation starts with fresh telemetry,
and existing agent-record readers see no change. Every write is one
`commit_indexed_tx` guarded by the agent record's version (the agent must still
be up or pending in that generation) and the locality record's version.

- **Home neighborhood** (`bind_home_neighborhood`): the neighborhood the agent's
  context is anchored in. Neighborhood, cell, node and predicate identifiers
  belong to the caller's graph. The registry neither names nor assumes them.
  Telemetry is home-relative: moving an agent to a different home neighborhood
  starts fresh read counts, recent bridge hops, and active zone while advancing
  `revision` monotonically.
- **Read locality** (`record_home_reads`, `record_home_reads_idempotent`,
  `locality_ratio`): `home_reads / (home_reads + cross_island_reads)`. When no
  read has been recorded the ratio is `None`, meaning unavailable.
  `record_home_reads_idempotent` takes a `batch_id` replay key for exactly-once
  accounting across caller retries; `record_home_reads` is at-least-once on
  retry after an ambiguous commit outcome. Cross-neighborhood reads are counted
  only through witnessed bridge hops.
- **Witnessed bridge hops** (`record_bridge_hop`): a `BridgeHopClaim` names a
  directed edge `source -[predicate]-> destination` and a target neighborhood.
  At one pinned snapshot, the registry reads three facts from a caller-named
  Membus graph index (`BridgeWitnessGraph`): the edge itself,
  `source -[membership]-> home` and `destination -[membership]-> target`. The
  two neighborhoods must differ, and if `expires_at_ms` is present it must be
  strictly greater than `observed_at_ms`. If any of these facts is missing, the
  claim fails with `RegistryError::Unwitnessed` and nothing is written. An
  accepted hop stores a `WitnessedEdge`, which external crates can neither
  construct nor deserialize; persisted `locality/<hex>` provenance relies on
  `AgentRegistryV2` as the trusted namespace writer, with load-time structural
  and `edge_id` (`bx1-<16 hex>`) verification. `updated_at_ms` advances
  monotonically across claims. The record keeps the 32 most recent hops while
  window-independent replay receipts make identical `hop_id` retries idempotent
  (and conflicting `hop_id` reuse a conflict) even after a hop ages out of the
  32-hop ring.
- **Zone of Influence** (`set_zone_of_influence`): a bounded weighted field of at
  most 64 cells, with an optional expiry. It is indexed per cell in
  `zone_by_cell`, and each posting carries its zone's total weight.
- **Collision advisories** (`collision_advisories`,
  `collect_collision_advisories`): a `CollisionScope` covers the whole fleet or
  one home neighborhood and has a threshold of 1 to 10,000 basis points. Each
  page examines up to `limit` zone-bearing agents and reports partners whose
  weighted Jaccard overlap `sum(min) / sum(max)` reaches the threshold. Both
  agents must be up in the generation that set the zone, and both zones must be
  unexpired at `now_ms`. Each pair is reported once. Coverage counts the
  subjects examined, and the cursor is bound to scope, threshold and namespace,
  following the same contract as `AgentPage`. A cell with more than
  `MAX_CELL_POSTINGS` postings is refused with `Capacity`. It is never sampled.
- **Fleet views** (`locality_page`, `collect_localities`): `LocalityScope::All`
  or `LocalityScope::Home(id)` over `locality_by_home`, with the same coverage
  and cursor contract.

```sh
membus-agent-registry --endpoint tcp://HOST:PORT collisions --threshold-bp 2500 --limit 50
membus-agent-registry --endpoint tcp://HOST:PORT localities --home NEIGHBORHOOD --all
membus-agent-registry --endpoint tcp://HOST:PORT record-hop AGENT \
  --graph-namespace NS --graph-index IDX --membership-predicate PRED --hop-json JSON
```

## CLI paging

```sh
membus-agent-registry --endpoint tcp://HOST:PORT by-node --limit 50          # first 50 machines
membus-agent-registry --endpoint tcp://HOST:PORT by-node --limit 50 --cursor <next_cursor>
membus-agent-registry --endpoint tcp://HOST:PORT by-node --all               # every machine
```

`list`, `by-tag`, `by-process` and `by-node` accept `--limit`, `--cursor` and
`--all`. When `truncated` is `true`, follow `next_cursor` before treating the
result as complete.

## Layout

- `src/lib.rs` — public facade re-exporting `AgentRegistryV2`, `AgentSnapshot`,
  `AgentSubscription`, `ProcessWatcher`, and typed domain models.
- `src/types.rs` — `AgentRecord`, `RegistrationEntry`, `ProcessIdentity`,
  validation rules, and ordered secondary-index key encoders.
- `src/registry.rs` — `AgentRegistryV2`, `AgentSnapshot`, and `AgentSubscription`.
- `src/roster.rs` — roster health survey and CAS-guarded stale eviction, layered
  above the registry and using only its public client and snapshot API.
- `src/roster/projection.rs` — `RosterPolicy`, `RosterHealth`, and the pure roster
  projection.
- `src/types/error.rs` — `RegistryError` and its Membus error mapping.
- `src/platform.rs` — slim Win32 kernel process handle, `GetProcessTimes`, and
  blocking `WaitForMultipleObjects` primitives (with safe non-Windows fallback).
- `src/watcher.rs` — bounded sharded `ProcessWatcher` publishing `kernel-down`.
- `src/cli.rs` — CLI client connecting directly to a `membus` v2 endpoint; it
  imports the registry, platform and types modules by crate path.
- `src/bin/membus-agent-registry.rs` — thin binary entry point calling `cli::main`.
- `tests/v2_integration.rs` — self-contained integration suite against an
  ephemeral in-process `membus` v2 server.
- `src/types/paging.rs` — `AgentScope`, `PageCursor`, `PageCoverage` and `AgentPage`.
- `src/types/locality.rs`, `src/types/zone.rs`, `src/types/locality_paging.rs` —
  `AgentLocality`, `BridgeHop`, `WitnessedEdge`, `ZoneOfInfluence`, overlap math,
  locality keys and indexes, and the locality and collision scopes and pages.
- `src/locality.rs` and `src/locality/` — locality writes, bridge-edge witnessing,
  locality pages and collision advisories, layered above the registry.
- `src/cli/locality.rs` — locality, hop and collision CLI commands.
- `tests/machine_pages.rs` — machines #50, #51 and #150 across 50-row pages,
  off-page revision discovery, scoped cursors and CLI paging.
- `tests/locality.rs` — witnessed and fabricated hops, generation binding, 51-row
  locality paging, and collision advisories checked against a brute-force oracle
  across resumable fleet and home-scoped pages.
- `tests/roster_burst.rs` — 50, 80 and 120 agent burst of fenced registration,
  heartbeats, role claims, exits, health projection and eviction with zero conflicts.

## Headless eligibility

Registry consumes the managed-ai-node portable policy for the identity fields
on a registration. The bundled definition is an exact copy from the published
Node edition. The conformance vectors are the same data with the drive-letter
colon of two path vectors written as the JSON escape `\u003a`:

- `src/types/headless_eligibility_v1.json` has SHA-256
  `7889b31c277322bc15e84197d88d981a2097bc3fbef820248fe91a9fdc4bece6`.
- `tests/fixtures/headless_eligibility_vectors_v1.json` has SHA-256
  `edb912768e14eba64a158526a49bdcec6026c3d4768745766c7a82671983a60a`.

Update both copies from a published Node edition and run the conformance tests.
Node evaluates executable paths, arguments, and working directories at execution.
Registry checks the composed record and its active contributions before writing
the lifecycle record.


## Verification

```sh
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --no-fail-fast
```

## Semantic Quality Controls

This repository tracks architectural layer boundaries, hotspot scores, circular dependency counts, lint suppression hygiene, and write-target isolation using [semantic-profiler](https://github.com/Latvor/semantic-profiler-oss) via `semantic-profile.json` and `semantic-baseline.json`.

The live semantic-budget job runs independently of the test suite. It checks
the current checkout with the pinned profiler and uses `semantic-baseline.json`
for comparison. It fetches full history so the check can use up to 100 commits
reachable from the checked-out `HEAD`. To reproduce it in PowerShell, use a
fresh, non-shallow clone at the revision under test.

```powershell
$profilerRoot = Join-Path $env:TEMP semantic-profiler
cargo install --git https://github.com/Latvor/semantic-profiler-oss.git --rev 1820e86dcb9f84e9d804141ae2f16c25e8db2e29 --locked --bin semantic-profiler --root $profilerRoot
& "$profilerRoot/bin/semantic-profiler.exe" check . --require-profile --base semantic-baseline.json --window 100
```

The check exits 2 when the current checkout exceeds a declared budget, including
a hotspot score above 180 or more than one phantom coupling. Retain the
committed baseline for comparison until a clean measurement is available.

CI also runs Clippy and the test suite, enforces the no-embedded-SQL dependency policy,
and validates the profile and baseline files on every push and pull request.
