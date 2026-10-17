# Shared resident storage client

The daemon's backend uses the supported resident client from membus at the exact
published Git revision in Cargo.toml and Cargo.lock. `src/backend.rs` owns only
registry policy: a 256KiB negotiated reply/frame bound, caller-provided mutation
IDs, UTC/monotonic deadline construction and OS conditional publication. It
contains no KV frame encoder, response parser or native connection code.
The former private `src/kv.rs` implementation is deleted.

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
resident pipe/state. It registers only its own test-process PID/creation identity,
verifies raw persisted head OS ack, stable IDs, exact opaque tags, duplicate and
changed-request neighbors, new-instance point reload, unregister and stale
revision refusal. It does not acquire the production registry singleton, expose
a daemon endpoint or install hooks. M3 reconstruction and broad adoption remain
separate work. Existing Python registry/client/acceptance files remain unchanged.

For native qualification, set `MEMBUS_TEST_RESIDENT` to a source-bound membus
executable and `MEMBUS_CLIENT_TEST_ROOT` to an owned scratch directory. Run
`cargo test --offline --locked` under the project's finite owned Job runner.
The fixture resident uses NoWindow, is stopped directly and waited/reaped on
every exit; registry watcher threads belong to the finite test process.
