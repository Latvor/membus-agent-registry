# membus-agent-registry

A generic Rust lifecycle registry on membus. Agents register session ids, exact kernel process identities, sockets and opaque caller tags. M1/M2 implement the CLI, Rust/Python clients, conditional persisted events and shared Windows process watchers. [REGISTRY1.md](docs/REGISTRY1.md) describes the realized protocol and bounds; [review dispositions](docs/REVIEW-DISPOSITION.md) retain the located reviews and fixes.

M3 source implements bounded reconstruction, watcher reattachment, pinned lookups/counts and committed-head wakes. Source qualification covers finite isolated histories; compatible installed store release, caller enrollment and continuing reconciliation remain separate adoption duties. Coverage is registered-only and supplies diagnostic lifecycle facts without process-tree or kill authority.

The Rust storage backend consumes the pinned public membus resident client; its former private KV wire implementation is deleted. [Shared client integration](docs/SHARED_KV_CLIENT.md) records the policy boundary, uncertainty and native qualification.
