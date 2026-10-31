# membus-agent-registry

A generic Rust lifecycle registry on membus. Agents register session ids, exact kernel process identities, sockets and opaque caller tags. M1/M2 implement the CLI, Rust/Python clients, conditional persisted events and shared Windows process watchers. [REGISTRY1.md](docs/REGISTRY1.md) describes the realized protocol and bounds.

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
resident storage or continuing service lifetime
