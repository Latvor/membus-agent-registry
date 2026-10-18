# Owned release and caller receiving

`cargo build --locked --offline --example operating_receiving` builds a bounded
Rust caller of the existing public Registry and Store clients. Run the example
with an explicit resident executable, Registry executable and fresh owned output
directory. The executables are inputs: the caller does not install or replace a
service, select a default, or connect to a production namespace.

The encounter starts an owned workload before enrollment, then exercises exact
process enrollment, shared watcher reconstruction, pinned lookup pages, opaque
tag filtering, subscribe-before-snapshot, committed wakes, delayed and duplicated
hints, foreign subscription refusal, an actual Registry process restart and the
owned workload's death. Every child starts without a console window and is
directly stopped and waited. An outer bounded Job owner must retain custody of
the caller and its children. Registry singleton refusal is preserved; a running
Registry is never displaced to run this encounter.

The encounter uses two registered heads and three revisions of one head. Its
result describes these finite owned data only. Existing cold-history capacity
and mutation uncertainty discriminators remain separate qualification. Passing
against an installed executable on an owned Store does not establish production
Store migration, rollback, default selection or another consumer's adoption.
Registration describes diagnostic membership and supplies no process-tree,
kill, semantic lifetime or native ownership authority. Missing enrollment never
prevents workload launch. Hints require current committed-head reconciliation.

The old daemon's subscription status and cancellation response are recorded
without interpreting restart as cleanup. Owner loss and historical token cleanup
remain distinct duties. The fresh owned Store is retained for inspection; it is
not promoted into a shared service.
