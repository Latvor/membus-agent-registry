# membus-agent-registry

A small generic Rust lifecycle registry on membus: agents register their session identifier, kernel process identity, socket and opaque caller tags; one watcher publishes up/down and removal facts. Runtime seat registration and router host lookup are its first clients. This repository holds the F-E6-5 plan, its review disposition, and later implementation commissioned separately.

Account: D:/projects/oulipoly/trunk/research/87_operations_representation/claude6-eco/ledger.json. Main checkout: D:/projects/membus-agent-registry/trunk; frontier worktrees: D:/projects/membus-agent-registry/worktrees. docs/PLAN.md defines the first client, interfaces, recovery and tests. This design delivery implements no tool or hooks.
