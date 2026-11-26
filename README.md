# membus-agent-registry

A generic Rust lifecycle registry on membus. Agents register session ids, exact kernel process identities, sockets and opaque caller tags. M1/M2 implement the CLI, Rust client, conditional persisted events and shared Windows process watchers. [REGISTRY1.md](docs/REGISTRY1.md) describes the realized protocol and bounds.

M3 source implements bounded reconstruction, watcher reattachment, pinned lookups/counts and committed-head wakes. Source qualification covers finite isolated histories; compatible installed store release, caller enrollment and continuing reconciliation remain separate adoption duties. Coverage is registered-only and supplies diagnostic lifecycle facts without process-tree or kill authority.

The Rust storage backend consumes the pinned public membus resident client; its former private KV wire implementation is deleted. [Shared client integration](docs/SHARED_KV_CLIENT.md) records the policy boundary, uncertainty and native qualification.

The CLI admits complete syntax before process lookup or service startup. Service
syntax is exactly:

```text
membus-agent-registry serve tcp|pipe ADDRESS --membus-pipe PIPE NAMESPACE
```

The transport, required flag, address shape, backing named-pipe address and
nonempty namespace are checked before singleton acquisition and registry worker
creation. TCP accepts loopback socket addresses and hostname/port forms; hostname
resolution and listener availability remain later transport operations. The
service and named-pipe operations require Windows.

Client commands remain register, register_launcher, unregister, get, inspect_host,
by_process, list, counts, health, subscribe and unsubscribe. Their existing
positional forms and options remain supported. Repeated client options keep the
last value. Opaque tag/cursor/token data and server-owned domain refusals remain
server concerns; numeric CLI operands are parsed before process lookup. Caller
PID fallback, launcher registration default, process-derived creation time and
automatic operation-ID normalization retain their existing policy. An explicit
operation ID still suppresses that automatic creation-time lookup. Deadline
clamping for the connection does not rewrite the requested wire deadline.

golden accepts exactly one JSON operand and emits the existing frame hex.
Unknown commands report the complete operation list. Invalid static syntax
returns the ordinary CLI error status without readiness output. Later listener
or backend failures are separate startup outcomes: the existing readiness
diagnostic follows registry construction and does not prove listener binding or
operating acceptance.

The selected tests/cli_admission.rs target exercises syntax and request assembly
with explicit/inert identity inputs. It does not qualify Windows transport,
resident storage or continuing service lifetime.

## Source and test layout

- `src/lib.rs` — public crate facade preserving top-level re-exports (`Registry`, `SubscriptionReply`, `client`, `json`, `native`, `pipe_io`, `frame`, `reply`, `sha256_hex`, `MAX_FRAME`, `MAX_TAGS`).
- `src/registry/` — core registry lifecycle (`mod.rs`), derived views, queries, summaries, and subscription tracking (`views.rs`), and pending kernel-down publication reconciliation (`pending.rs`).
- `src/protocol/` — Registry/1 opcodes, refusal codes, frame encoding, SHA-256 helper (`mod.rs`), and strict JSON AST/codec (`json.rs`).
- `src/store/` — outbound `membus` KV repository policy (`mod.rs`).
- `src/client/` — published Registry/1 client SDK (`mod.rs`).
- `src/transport/` — Windows overlapped named-pipe IPC (`mod.rs`, `pipe_io.rs`).
- `src/platform/` — Windows process, handle, security-identifier, and singleton FFI (`mod.rs`, `native.rs`).
- `src/daemon/` and `src/main.rs` — binary-only CLI parser (`cli.rs`), TCP/named-pipe server listeners (`listener.rs`), and thin daemon entrypoint (`main.rs`).
- `tests/` — unified external test tree covering wire protocol (`protocol.rs`), core registry and store error mapping (`domain_core.rs`), derived views and subscription state (`views.rs`), CLI syntax admission (`cli_admission.rs`), daemon listener disconnect resilience (`daemon_transport.rs`), and live-resident Windows receiving suites (`shared_backend.rs`, `m3.rs`, `m3_receiving.rs`). Inline `#[cfg(test)]` suites in `src/` are limited strictly to private white-box mock-transport and Win32 FFI completion tests in `src/client/mod.rs` and `src/transport/pipe_io.rs`, with no duplicated behavioral test homes across `src/` and `tests/`.
