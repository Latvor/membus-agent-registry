# Shared resident storage client

The daemon's backend uses the supported resident client from membus at the exact
published Git revision in Cargo.toml and Cargo.lock. `src/backend.rs` owns only
registry policy: a 512KiB negotiated KV reply/frame bound, caller-provided mutation
IDs, UTC/monotonic deadline construction and OS conditional publication. It
contains no KV frame encoder, response parser or native connection code.
The former private `src/kv.rs` implementation is deleted.

Registry/1 ingress remains 256KiB and encoded records remain bounded by
256KiB minus 128 bytes. A complete conditional KV frame also carries 46 fixed
bytes plus operation ID, namespace and key (each at most 1,024 bytes). The worst
otherwise admitted body is therefore 265,134 bytes, below the separate 512KiB
backend offer. This accommodates long generated death-operation IDs without
raising record/service admission. The offer also bounds incoming KV replies;
the shared client enforces the actual negotiated value before sending.

Registry's immutable revision envelope and conditional head publication retain
their original stable `<caller-id>:envelope` and `<caller-id>:head` identities.
Each CAS calls the shared client once, with OS ack and explicit expected version.
It does not retry a mutation, choose a new ID or open a Store. Complete replies
must meet shared version/opcode/request association and exact achieved OS mode.
Committed conflicts12 and pending conflicts19 remain separate refusals.
Unknown mutation outcomes map conservatively to16, with transport/pending
timeout uncertainty17 preserved. Read-side protocol loss stays unavailable1003.

The existing deterministic head reconciliation remains in registry. If an
uncertain exchange poisoned its connection, registry explicitly opens a fresh
connection for that GET only. A new connection/epoch is never permission to
replay the old mutation. Exact stored head bytes can establish the intended
outcome; unavailable readback keeps uncertainty and evicts the cache as before.
Registry's service-protocol client and `src/pipe_io.rs` remain necessary for
registry/1 transport, separate from the deleted KV adapter.

`tests/shared_backend.rs` runs a real Registry consumer against a fresh owned
resident pipe/state. It registers only fixture-owned exact PID/creation identities,
verifies raw persisted head OS ack, stable IDs, exact opaque tags, duplicate and
changed-request neighbors, new-instance point reload, unregister and stale
revision refusal. Independent reads compare immutable envelopes and persisted
unregister bytes, including a fresh-instance down reload. A long-ID,
multi-contribution native-death history measures complete up/down frame lengths
and retains a real record-capacity refusal neighbor. A test-only transparent
pipe encounter forwards real resident traffic, captures exact mutation IDs,
and corrupts only the committed head reply's request association. It observes
registry-owned fresh HELLO/GET-only recovery with available and unavailable
readback, without resending mutations. The unavailable case retains uncertainty;
it does not repair deferred pending-down ownership/restart behavior.
These fixtures do not acquire the production registry singleton, expose
a daemon endpoint or install hooks. M3 reconstruction and broad adoption remain
separate work. Existing Python registry/client/acceptance files remain unchanged.

For native qualification, set `MEMBUS_TEST_RESIDENT` to a source-bound membus
executable and `MEMBUS_CLIENT_TEST_ROOT` to an owned scratch directory. Run
`cargo test --offline --locked` under the project's finite owned Job runner.
The fixture resident uses NoWindow, is stopped directly and waited/reaped on
every exit; registry watcher threads belong to the finite test process.
