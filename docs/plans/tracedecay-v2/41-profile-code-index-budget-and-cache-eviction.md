# Profile code-index budget and cache eviction

## Status

Accepted for the `raimonade/tracedecay` fork. The pure admission planner is
implemented in
`crates/tracedecay-usecases/src/retention/code_index_storage_budget.rs`.
Filesystem census, durable recency, reservation, and eviction execution remain
to be integrated. Runtime stays contained until the end-to-end proof passes.

## Problem

A project store contains one code-index scope per canonical worktree root:

```text
projects/<project-id>/code-index-v1/<sha256(canonical-worktree-root)>/
```

Generation retention bounds history inside one scope. Scope reconciliation
collects a scope only after every authority proves it stranded for seven days.
Those mechanisms are safe, but they do not bound storage for many projects or
Git-visible worktrees that remain valid. Real large scopes are several GiB, so
live-scope count multiplied by scope size can exhaust a profile even when every
scope is internally clean.

The filesystem remains the final hard safety boundary. Product admission must
stay below it rather than discovering exhaustion through `ENOSPC`.

## Decisions

1. **Budget the whole profile when admitting code-index growth.** Scope
   candidates carry their own bytes; `non_scope_bytes` includes every other
   measured profile byte, including sessions, models, receipts, quarantine,
   and sidecars.
2. **Use high-water admission, low-water eviction, and emergency headroom.**
   Headroom is not available to ordinary builds. Crossing high water selects
   enough safe LRU candidates to target low water and avoid eviction thrash.
3. **Treat code scopes as reconstructible caches only after proof.** Enrollment,
   project aliases, source repositories, and user data survive cache eviction.
4. **Keep stranded retention unchanged.** Budget eviction is a distinct
   authority; a live worktree is not falsely relabelled stranded.
5. **Never infer eviction safety from age or size alone.** Unknown authority
   pins a scope and may produce typed budget exhaustion.
6. **Do not hard-lock one project.** Policy is profile-wide and project-neutral.
7. **Do not implement ad hoc hardlink deduplication.** Shared content-addressed
   segments remain Plan 40 work after budget safety is delivered.

## Admission module

`plan_code_index_storage_admission` accepts:

- validated maximum, low-water, and emergency-headroom bytes;
- a complete profile scope census;
- profile bytes outside those scope directories;
- reservations already granted to builds;
- the new request's conservative reservation.

Each candidate is either reclaimable or pinned by one explicit reason:

- current admission;
- mounted scheduler;
- verified-generation lease;
- vector dependency;
- build in flight;
- retention journal;
- migration grace.

The planner is deterministic by `(last_used_at_micros, project_id, scope_hash)`.
It returns either a revalidatable eviction plan or
`CodeIndexStorageBudgetExhaustedV1`, which reports observed, reserved,
requested, reclaimable, pinned, and required-reclaim bytes. Duplicate census
identities and arithmetic overflow are typed errors.

The planner grants no reservation and deletes nothing. The daemon adapter owns
those effects.

## Required runtime invariants

A scope is budget-reclaimable only when all are true at plan and execution:

- not the scope requesting admission;
- no mounted scheduler or cold-mount reservation;
- no in-flight build, text projection, query, or verified-generation lease;
- no pending, ready, or published vector dependency;
- no unfinished generation/text/scope retention journal;
- filesystem identity, byte size, and durable recency match the census;
- source remains reconstructible;
- the complete profile census revision is unchanged.

The daemon rechecks these under one profile admission lock immediately before
quarantine. Quarantine bytes continue counting against the budget until unlink
finishes.

## Failure semantics

- A new scope that cannot reserve capacity reports unavailable coverage with
  `storage_budget_exhausted` evidence.
- A refresh denied for capacity keeps its prior generation serving and reports
  truthful stale coverage.
- No successful empty result and no retry loop while the capacity/liveness
  revision is unchanged.
- `ENOSPC` rolls back the current SQLite transaction, leaves the prior active
  pointer intact, and preserves resumable staging or quarantine evidence.
- Unknown, truncated, changing, or corrupt authority deletes nothing.

## Delivery slices

### 1. Pure policy — implemented

- typed budget and exhaustion values;
- deterministic LRU planner;
- pinned-scope refusal;
- concurrent-reservation accounting input;
- unit coverage for low/high water, impossible admission, tie ordering,
  duplicate census rows, and invalid budgets.

### 2. Read-only profile census

Add one bounded inventory that measures all profile bytes exactly once and
returns scope rows plus non-scope bytes. The inventory must:

- reject symlinks and noncanonical project/scope layouts;
- include quarantine, WAL, SHM, model, session, and receipt bytes;
- cap directory entries and fail closed on truncation;
- emit a revision/digest for compare-and-swap revalidation;
- initially classify every scope pinned.

### 3. Durable, coalesced recency

Record scope use at the scheduler/query seam no more than once per configured
interval. Seed existing scopes from conservative durable evidence and apply a
migration grace period when recency is unknown.

### 4. Reservation and safe candidate proof

Install a profile-owned authority in `DaemonInvocationState`:

- serialise census, planning, eviction, and reservation commits;
- count every in-flight reservation;
- derive pins from scheduler/build/query/vector/journal authorities;
- memoise denied admissions until the authority revision changes.

### 5. Eviction execution

Deepen existing scope retention instead of adding a second deletion mechanic:

- preserve scope lock and identity checks;
- journal, quarantine, receipt, unlink;
- retain receipts outside deleted scopes;
- add a budget-eviction proof distinct from stranded liveness;
- remove vector source bindings only after the durable filesystem decision;
- leave enrollment and project aliases intact.

### 6. Admission wiring

Reserve before cold source generation and revise the reservation after sealed
source/text estimates are known. Mounting an already complete scope requires no
build reservation. Publication releases unused reservation bytes.

### 7. Configuration and observability

Expose profile maximum, low water, and emergency headroom as validated owner
configuration. Defaults must account for non-code profile stores and stay below
the physical image ceiling. Report used, reserved, reclaimable, pinned,
evicted, and denied bytes through Doctor/dashboard/daemon events.

## Proof plan

1. Planner tests cover selection, pins, overflow, duplicate census identities,
   impossible requests, and deterministic ties.
2. Race two cold mounts when only one reservation fits; exactly one succeeds and
   `used + reserved` never exceeds usable capacity.
3. Build scopes A and B, release A's leases, admit C, and prove A alone is
   evicted. B remains searchable. Querying A rebuilds and returns its planted
   symbol.
4. Pin every scope and prove a typed capacity denial with no deletion.
5. Crash before receipt and prove quarantine rollback; crash after receipt and
   prove restart finishes unlink. Quarantine bytes remain counted throughout.
6. Cover dirty worktrees, vector dependencies, active queries, interrupted text
   staging, unknown recency, and no `branches/*.db`.
7. Real run: Spotwise root, Ankara worktree, and at least one unrelated project
   under a deliberately low test budget. Verify deterministic eviction,
   restart/search recovery, profile below 10 GiB, and daemon RSS below 8 GiB.

## Upgrade path

Budget eviction is the near-term operational bound. Plan 40's partitioned,
content-addressed generation storage is the structural efficiency improvement:
per-scope manifests can eventually share unchanged project-local segments.
Cross-project deduplication remains a separate trust-boundary decision.
