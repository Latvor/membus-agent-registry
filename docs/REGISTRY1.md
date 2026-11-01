# Registry/1 implementation

First client: the runtime submits agent session ids, exact host PID and optional
kernel creation FILETIME with a caller-chosen opaque JSON tag object. The registry
reads no provider profile, session file or transcript. Fleet's PID/creation-time
and Job Object work is prior identity work; this diagnostic registry supplies no
tree ownership, kill authority or exclusivity guarantee. Runtime loop entries
remain the runtime's responsibility.

Windows, Rust standard library and Win32 FFI; no third-party dependencies. The
Python client uses its standard library. The Rust daemon's storage backend uses
the public `membus::client::Client`, pinned to an exact published Git revision in
Cargo.toml/Cargo.lock. Fetch that dependency once, then build offline/locked.
Native pipe access allows current user and SYSTEM;
the per-user Global mutex prevents concurrent daemon ownership. TCP loopback is
an unauthenticated test transport; use the named pipe for user-scoped integration.

CLI: `serve pipe ADDRESS --membus-pipe PIPE NAMESPACE`; `register ID PID [SOCKET]`,
`register_launcher ID PID`, `unregister ID --pid PID --creation-filetime FILETIME`,
`get ID`, `health`. Client options: `--endpoint`, `--deadline-ms` (default250),
`--tags-json`, `--registration-id`, `--op-id`, `--expected-revision`, `--codec-id`.
`unregister ID` uses REGISTRY_CALLER_PID when explicit PID is absent. Native hooks
are caller-owned adapters that pass their native host identity, not the hook PID.
The Rust library exports Client and the Python library exports Client/Refusal.
The wire and generic Rust/Python calls use `caller` when registration_id is
omitted, for both host and launcher. The CLI supplies `launcher` for an omitted
launcher ID; an omitted host ID still uses `caller`. Thus omitted-ID CLI calls
join separate contributions while generic calls address one contribution.
Use explicit distinct IDs (for example `launcher` and `runtime`) to express a
portable join. Reusing one ID for a kind change replaces that contribution and
requires its current expected_revision. These existing adapter defaults do not
qualify compatibility for installed callers relying on omission.

Wire version membus.registry/1: little-endian u32 body length, u16 major1/minor0,
u8 opcode, u64 request id, UTF-8 JSON object; replies use opcode|128, same id and
u16 refusal code before JSON. Hello opcode1 names protocol; register2, unregister3,
register_launcher4, get5, health6. Frame bound256KiB, tags65536 UTF-8 bytes,
id384 bytes (hex-encoded backing keys stay inside kv/1's1024-byte bound), socket
4096 bytes, op_id128 bytes. Duplicate JSON members and malformed optional integers
refuse. tags_bytes is preserved exactly and parsed for an equivalent object;
field names and values retain their caller's meaning; JSON nesting is bounded64 levels. Deadline_ms is a positive
relative admission/publication budget up to30s. Transport I/O has per-operation
idle timeouts, with cancellation drained before overlapped buffers/handles close;
there is no whole-connection wall-time guarantee against a slowly streaming peer.

Refusals:1 version,2 unsupported,3 malformed,4 too_large,5 deadline,6 busy,
7 capacity,12 conflict,13 retry_window_expired,14 op_id_mismatch,16 io_failed_uncertain,
17 pending_timeout_uncertain,18 dedup_full,19 pending_conflict,1001 not_registered,
1002 process_unknown or creation mismatch,1003 unavailable,1004 incomplete.
Backing refusals20 cursor_expired,21 invalid_cursor,22 snapshot_full,
23 resume_gap and24 subscription_missing retain their backing
numbers; callers must treat refused capture as incomplete rather than empty.
The Python consumer may report these numeric errors without named categories.
The Rust client keeps its `io::Result` interface. For a complete associated
decoded refusal, `client::Refusal::from_error(&error)` borrows the numeric
`code()` and decoded `detail()` without parsing error text. Display remains
`registry_refusal:<code>:<encoded JSON>` for existing consumers. Transport,
association and decoding failures have no typed refusal. A complete refusal
leaves the channel reusable; an indeterminate exchange requires explicit
reconnection and does not automatically replay the operation.
A failed
enrollment permits launch. An absent registered record differs from unavailable
daemon/store and does not assert a native process is absent. Access-denied or
unresolvable identity never becomes an authoritative down observation.

Register opens SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION and reads creation
time from that handle. One watcher is shared per (PID,creationFILETIME), across
ids. Completed zero-time WaitForSingleObject polls every20ms leave no pending wait.
On process end the watcher handle closes before persistence retries; matching
contributions and the current primary identity become kernel-down. Stale callbacks
match exact identities and cannot down a replacement generation. Caller unregister
ends its contribution while native process lifetime remains independent. An ended
registration can be replaced by another native identity with a new generation.
Launcher registration is pending; host registration joins without losing either
tag map. Ending a launcher preserves a live host. Parent identity remains unknown
unless a caller describes a relationship in its own tags.
Caller withdrawal and native contribution retirement use the same aggregate
rule: an up host yields up, otherwise an up launcher yields pending, otherwise
down. Native proof affects primary process-state/basis only for that exact
identity; ending another contribution does not make a still-live primary dead.
Already committed stale-aggregate heads are not rewritten or given a stricter
import rule. Reads/no-ops can continue to expose their persisted state, including
pending with all contributions down. Historical-population qualification or
repair remains separate from this producer correction and installed adoption.

Read/write path: point read head/<hex-id> from membus kv/1; mutations first prepare
immutable revision/<hex-id>/<revision>/<content-hash> then conditionally publish the head at OS
acknowledgement. Events are persisted in those records; committed-head hints use
the existing membus.change/1 delivery and fresh GET reconciliation described below.
Same op_id and normalized request repeat the original revision for10min;
recognized historical replay retains its recorded revision. An unrecognized new
operation validates the current committed head before no-publication success;
invalid or unavailable readback cannot become cached success. This point check
does not prevent another writer changing the head after observation.
changed request refuses. Dedupe8192 entries/32MiB, cached records2000/32MiB, attempted
logical value writes128MiB per daemon run,256KiB revision bound. Content-keyed envelopes keep distinct orphan attempts separate; stored bytes verify hash collisions before reuse. On uncertain head publication an exact head readback establishes its outcome; competing heads refresh the cache. Diagnostics expose logical
attempted bytes, watcher/native handle counts and registered_only coverage.
Immutable history accumulates across daemon runs: retention requires the future
owner slice. No physical disk-byte or capacity claim follows from logical counts.

M3 source adds inspect_host (get opcode5), by_process7, list8, counts9,
subscribe10 and unsubscribe11. Reconstruction captures committed head keys through
the shared SDK's pinned snapshot and pages: at most2000 heads/16MiB. Invalid or
incomplete scans retain the previous cache and report incomplete. Up contributions
reattach one exact-identity watcher; proven dead identities enter the existing
conditional down path. Unknown identity never becomes down. The watcher refreshes
every60s and retries failed reconstruction after5s.
Restored native monitoring requires successful complete reconstruction. A cold
instance whose capture persistently refuses has no previous watchers or queued
deaths; fresh point GET, retry success and zero pending work do not restore them.
The32MiB publication/cache allowance does not imply capture within the smaller
16MiB head-key/value bound. Valid representable heads within that count/byte
limit and sufficient backing capacity for all charged history are prerequisites.
Pending deaths are deduplicated and discharged per record. Already completed
transitions do not create another revision because a sibling publication failed.
Missing cache entries require a fresh validated point read before responsibility
can be discharged; full namespace reconstruction is not required for that read.
Internal publications retain both exact shared-SDK attempts, bytes, base version,
store epoch and phase under a32MiB logical reserve. Unknown sends are reconciled
by reads and are never automatically replayed. A validated intervening committed
head can justify a distinct conditional attempt; refusal13/14 alone cannot.
An unchanged uncertain phase or changed store epoch retains work for disposition.
Kernel wait, creation mismatch and OS87 absence retain distinct down bases.
Internal down publication clears unrelated caller retry fingerprints.
Health separates pending-down count/last error from committed-scan completeness.
Cache gaps after invalid/unavailable reconciliation preserve exact watcher
membership. Partial point reads prune only proven ended/replaced membership;
confirmed absence retires only that ID, while complete validated capture can
retire absent IDs. Native end transfers retained membership into pending work.
Live and pending observation ownership jointly reserve at most2000 distinct IDs
and128MiB logical units:128 per identity and32 plus ID bytes per identity/ID pair,
deduplicated across live/pending maps. Admission and complete reconstruction
check this reserve before adding owners. Health reports IDs, memberships and
logical bytes; this is an accounting bound, not measured physical memory.
Namespace snapshots also charge retained revision envelopes before these head
limits apply; effective store snapshot capacity/history policy is a dependency.

Queries retain at most8 pinned views/32MiB for30s, with128 records/page and the
existing frame bound. Tags retain the64-level input limit; stored records allow
67 levels and replies70 for their bounded wrappers. Before publication, complete
SDK request encodings and the largest get/query/subscribe wrappers are checked,
including reserved later internal metadata. Unrepresentable legacy/external heads
report incomplete. No migration or deletion follows. Continue with the complete original query and returned
cursor. Exact tag-value source bytes retain internal whitespace and number
spelling. Counts are distinct registered IDs; up requires up registration state
and a fresh exact primary process observation. Tag-filtered up additionally requires
an up, verified contribution carrying that exact value; ended sibling tags remain
visible but cannot supply live membership. Unknown is separate. Snapshot
time/age and daemon epoch accompany the result. Complete describes the committed
scan; more marks remaining pages. Machine-wide completeness is always false.

Subscribe requires an already listening caller-owned named pipe. It registers
committed head hints before capturing the returned snapshot. Buffer hints during
that capture, read remaining pages, then reconcile by get. Existing membus.change/1
frames carry head key and committed KV version without values; get returns the
registry revision. The Rust reconcile_hint method re-reads rather than applying
hint contents, and checks subscription/store/daemon epoch and committed KV version.
Get/inspect_host perform a fresh validated committed read, refusing malformed or
unavailable readback rather than falling back to cached metadata. Restart requires fresh
subscription and snapshot. Callers refresh at most60s apart and unsubscribe when
done. There is no automatic request pump or continuing host. Socket delivery is
not receipt, meaningful uptake or native authority.
Captured store epoch must match the admitted subscription epoch before setup
succeeds. The daemon reserves bounded tracking for at most64 known subscriptions;
failed setup retains cancellation ownership, retried every5s with a250ms budget.
Transport replies hold an in-flight token guard through encoding and write.
Bounds, encoding or write failure returns known-token ownership to cleanup;
direct Rust dispatch hands the returned value to its caller. A successful write
still does not prove that a caller received the token.
Late reply finalization changes only a still-in-flight entry, preserving later
cancellation intent and never resurrecting a successfully removed token.
Cancellation, confirmed missing token or epoch change discharge that known work.
Health reports tracked and cleanup-owed counts. Lost SUBSCRIBE replies before the
token is known and durable cleanup across daemon loss remain unsupported lifecycle
conditions. Never retry creation automatically to conceal that uncertainty.
Fresh point reads serialize cached records, and bulk membership/watcher attachment
can repeat work quadratically. Pending processing holds shared state with per-record
budgets, not a whole-batch deadline. No production latency, RSS or load capacity is
qualified by these construction bounds or the owned finite receiving fixtures.

Only the latest caller operation fingerprint survives restart; the in-memory
retry window is not a persistent multi-operation history. Older heads without
the fingerprint report incomplete for that repeated ID. Source and owned receiving
do not qualify downgrade/re-upgrade histories: older binaries can retain a stale
fingerprint while changing the operation ID. That compatibility case requires its
owner's correction and discriminating control. Source and owned receiving
do not establish installed/default adoption. Compatible store release, explicit
SDK/adopter joins, capacity and caller enrollment/reconciliation remain required.

Implementation references: [registry core and wire framing](../src/lib.rs),
[committed-head queries and subscriptions](../src/m3.rs), and the
[Rust client](../src/client.rs). These describe the built source; the operating
and adoption limits above remain separate.
