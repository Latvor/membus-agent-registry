# Owned release and caller receiving

`cargo build --locked --offline --example operating_receiving` builds a bounded
Rust caller of the existing public Registry and Store clients. Run the example
with an explicit resident executable, Registry executable and fresh owned output
directory, optionally followed by a status-query delay in milliseconds (0–30000).
The delay exercises opening a fresh read connection after the resident's
five-second idle limit. The executables are inputs: the caller does not install or replace a
service, select a default, or connect to a production namespace.

After successful diagnostic infrastructure setup, the encounter starts an owned
workload before enrollment, then exercises exact
process enrollment, shared watcher reconstruction, pinned lookup pages, opaque
tag filtering, subscribe-before-snapshot, committed wakes, delayed and duplicated
hints, foreign subscription refusal, an actual Registry process restart and the
owned workload's death. Every child starts without a console window and is
directly stopped and waited. An outer bounded Job owner must retain custody of
the caller and its children. Registry singleton refusal is preserved; a running
Registry is never displaced to run this encounter.

The encounter uses two registered heads. One head reaches revision 3 during its
enrollment/update phase; native-death publication advances both histories later. Its
result describes these finite owned data only. Existing cold-history capacity
and mutation uncertainty discriminators remain separate qualification. Passing
against an installed executable on an owned Store does not establish production
Store migration, rollback, default selection or another consumer's adoption.
Registration describes diagnostic membership and supplies no process-tree,
kill, semantic lifetime or native ownership authority. Actual adopters must keep
launch independent of enrollment failure and unavailable infrastructure. This
encounter demonstrates zero-enrollment launch with available infrastructure.
Hints require current committed-head reconciliation.

The old daemon's subscription status and cancellation response are recorded
without interpreting restart as cleanup. Owner loss and historical token cleanup
remain distinct duties. The fresh owned Store is retained for inspection; it is
not promoted into a shared service.

## Current endpoint and actual process receiving

Build `--example operating_pilot` with the same locked/offline Cargo command.
Its two explicit operations are:

```text
operating_pilot readonly EXISTING_NAMED_PIPE NEW_REPORT_DIRECTORY
operating_pilot pilot RESIDENT_EXE REGISTRY_EXE IDENTITY_JSON NEW_OWNED_DIRECTORY WATCH_SECONDS
```

`readonly` uses the public Store client for negotiation, a snapshot and one
empty page in a fresh caller-owned namespace, acknowledgment of release of that
exact snapshot token, and an absent point lookup. It does not independently
measure snapshot deallocation. It sends no value-mutation or subscription request. Only an
explicit Windows named-pipe path is accepted before SDK entry. The name check
is a caller input precondition; it authenticates neither the server nor its
source image and does not establish generic transport safety for other SDK
callers. Supply the endpoint's actual independent image/identity evidence.
No production namespace data or production capacity is qualified by this probe.

`pilot` accepts one to five explicitly authorized, already running process
identities. Its input is the existing identity projection: an array containing
`role`, numeric `pid` and decimal-string `creation_filetime`. The caller
revalidates each exact generation and reports ended, unobservable or refused
enrollment separately. It does not launch or stop any of these processes.
Explicit `runtime-diagnostic` contribution IDs and opaque caller/role/scope tags
describe diagnostic associations only.

Exact repeated role/PID/creation rows share one enrollment and one expected
head; each original row retains its input index and duplicate association in the
product. Different roles on one generation remain different heads. Conflicting
identity mappings produce a non-success terminal product before services start.
If no enrollment is confirmed, the caller records all row outcomes, attempts
known-subscription cleanup and service stop/wait, and emits `PILOT_RESULT.json`
with exit 2. It emits no successful READY and makes no empty-Store inference
from refused or uncertain writes. Cleanup failures remain explicit. Report-file
survival under arbitrary crashes or filesystem failure is outside this scope.

The pilot starts owned services on unique endpoints with a 128 MiB Store state
limit, 16 MiB maintenance reserve and default-forever retention. It subscribes
before enrollment, reconciles a committed hint for each distinct enrolled head,
emits a public ready product, and samples point lookups for 1–300 seconds. It
then restarts only its own Registry, captures a fresh subscription, reconciles
an actual conditional metadata-update wake when a producer remains observable,
and verifies backend inactivity after cancellation of both retained known
tokens. Absence of an eligible metadata update is reported as a skipped or
refused outcome.
The update acknowledgment is checked against the intended identity, generation,
contribution, revision, operation and exact tags. A fresh GET supplies its bound
KV version. Only a matching head/version notification can qualify that update;
unrelated and older hints remain observations. A later target transition or
unavailable binding remains inconclusive. The frame-read loop uses an absolute
five-second budget after connection; each public reconciliation retains its
five-second request bound. Connection establishment still depends on the outer
Job bound. Controlled typed other-head, stale-tag and older-hint neighbors run
through the same update checker and are labeled qualification controls.
The final product records actual outcomes and service stop/wait completion;
the enclosing Job receipt separately establishes whole-operation settlement.

These bounded examples provide neither a continuing native custody callback nor
automatic periodic refresh, natural-completion receiving, installed enrollment,
lost-token recovery or media adoption. A recipient's actual use of live lookup
results remains separate evidence from emitting a ready product.
