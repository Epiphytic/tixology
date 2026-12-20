# Bounded phase scheduling preview

A project administrator configures a signed policy for an accepted phase with `POST /phases/PHASE/schedule`. Phases with no policy continue to use their existing claim behavior. A policy applies to the tasks in its subtree, including tasks in accepted nested phases. Existing phase criteria, workflow pins, revision fences and role authority still apply.

```json
{
  "parallelism": 2,
  "build_limit": 1,
  "review_limit": 2,
  "integration_limit": 2,
  "aging_seconds": 60,
  "expiry_retry_limit": 3
}
```

| Setting | Bound |
| --- | --- |
| Overall parallelism | 1–64 live leases |
| Each stage limit | 1 through overall parallelism |
| Aging threshold | 1–3,600 seconds |
| Unsuccessful expiries before an alert and retry stop | 1–16 successive leases for one role |

The phase limit applies to ordinary task build leases and to the supported staged working profiles for build, ontology and technical review, and integration. An ordinary lease and a staged lease compete for the same capacity. The server rejects a new policy that is already exceeded or that contains open preview pins without the accounting contract. Each applicable enclosing policy must permit a new lease. The existing one-builder ceiling on the phased coordinator profile also applies. Claim authorization, reservation and the first successful claim marker share the host write transaction. Review and integration each acquire a new slot after the previous eligible lease retires. Renewal extends a live reservation. Handoff, a recorded retirement, lease expiry or completion releases capacity.

A signed `GET /phases/PHASE/schedule` requires read access to the phase and returns the policy, live occupancy, idle listeners, scoped ready candidates and scoped expiry alerts. It uses task eligibility, role authority and exact claim evidence from signed workflow status. It examines at most 512 open staged pins and reports an error if the scope exceeds that bound. Each ready record includes the exact work revision, pinned digest, expected state, claim role and the corresponding workflow status step. The write routes still check the evidence and capacity in the transaction that acquires the lease. The signed claim acquires the reservation.

Among non-aged candidates, integration ranks before review and review before build. Within a stage, a started owning phase ranks first. Within each group, the server uses the [task priority rules](../task-loop.md#work-a-lease). An assigned priority of 255 takes precedence over all calculated priorities. Earlier task acceptance and then canonical path resolve ties. Once an eligible candidate has waited for the configured threshold, it enters the oldest-first cohort ahead of younger work, ordered by the recorded queue time, acceptance and path. Continued new arrivals cannot overtake that cohort. Live leases, blocked prerequisites and unauthorized candidates are excluded before ranking. Ranked dispatch uses this order. A named manual lease claim still checks capacity and retry limits. Manual claims can consume capacity ahead of the ranked queue. The ordinary unpinned queue uses the same task priority rules and skips tasks blocked by phase capacity.

A signed `POST /phases/PHASE/schedule/listeners` records an actor's listener heartbeat with `stage` and `seconds`. Stages are `build`, `review` and `integration`, and heartbeat lifetimes are 1–300 seconds. Idle reports count current registrations separately from lease holders. The server checks the separate workflow grants when a listener claims work. The retry threshold stops a new staged claim for the affected role after consecutive unsuccessful expiries. An operator can review the alert and raise the applicable retry policy within its bounds before retrying.

## Productive build capacity

Schema 113 treats the configured build limit as a ceiling. The
[multi-builder supervisor](../../integrations/agent-turn/README.md#run-a-pool-with-multiple-builders)
records a decision before starting listeners and continues after launch.
A phase containing scoped work starts with one build slot even before
the first decision. Older phases without scopes or decisions retain their
static policy until the supervisor starts. Keep separate owning phases
for independent builders when a pinned profile permits one builder per
owner. Review and integration retain their own limits and share overall
capacity with builds.

Declare ownership in the task document. Use canonical repository paths,
named regions, shared interfaces and intended changes. For example,

```json
{
  "scaling_scope": {
    "files": ["qa/test_widget.py"],
    "regions": ["src/widget.rs#render"],
    "interfaces": ["widget-view"],
    "changes": ["widget-layout"]
  }
}
```

Disjoint named regions can share a file. A whole-file entry covers all
regions. Shared interfaces or changes conflict even across files.
Unknown scopes run alone. Readiness, dependency checks, active claims,
the owning profile and enclosing limits still apply. The ranked admission
list is advisory. Each claim checks current capacity and competing scopes
inside the transaction. A lower limit lets active work drain.

Project administrators can inspect `scaling` on the signed schedule and
record a decision with `POST /phases/PHASE/schedule/scaling`. Send an
empty JSON object to reassess. Optional settings persist across calls.

| Setting | Default | Range |
| --- | ---: | --- |
| `window` in seconds | 300 | 1–3600 |
| `ttl` in seconds | 300 | 1–3600 |
| `budget` in builders | 5 | 0–64, with zero pausing new builds |

Supply up to 64 observations in `events`. Each has a task `id`, a `kind`
and a lowercase SHA-256 `digest`. Use `diff`, `test`, `log` or `resolved`
for fresh progress. Only use `overlap`, `invalidated`, `repair`,
`review_retry` or `test_retry` when another assignment caused the work.
Identify that assignment in `other`. The server checks overlapping leases.
Ordinary test-driven development and unrelated failures have no such
attribution. The host timestamps observations, rejects completion events
from callers and reads accepted outcomes from the closeout ledger.

A productive observation window can add one slot. After completion
samples exist, the scheduler compares accepted counts with the earlier
window. Two weak windows reduce capacity. Attributed interference backs
off immediately. Empty queues report zero and can restart on demand.
The decision includes active and productive counts, the selected limit,
reason, next check and rolling metrics. Idle time measures assigned
seconds without fresh evidence. Consecutive windows may overlap.
The server stores the inputs and decision with the signed request ID.

### Controlled comparison

Run the scaling tests with `--nocapture` to print the simulation results.
Thirty ranked tasks each require three simulated seconds. Consecutive
pairs compete for the same file across five files. A conflicting worker
waits while the other makes progress. The fixed policies take queue order.
All four runs completed all 30 tasks. These rates describe the fixture.

| Policy | Elapsed seconds | Accepted/hour | Idle worker-minutes | Conflict pairs |
| --- | ---: | ---: | ---: | ---: |
| Fixed 1 | 90 | 1200 | 0 | 0 |
| Fixed 2 | 48 | 2250 | 0.05 | 1 |
| Fixed 5 | 27 | 4000 | 0.50 | 10 |
| Adaptive | 27 | 4000 | 0 | 0 |

## Local verification

Build both hosts with `workflow-role-preview`, the working roles flag, and the exact phased coordinator and reviewed merge recovery qualifications described in the [package guide](phased-coordinator.md) and [merge recovery guide](w2d-merge-proofs.md). Use a disposable signer and local workerd configuration with a prebuilt shim. Run the fake-clock and storage checks from the repository root.

```sh
cargo test --locked --manifest-path crates/domain/Cargo.toml --features workflow-role-preview \
  --lib sustained_build_arrivals_keep_downstream_and_older_unstarted_work_serviceable
cargo test --locked --manifest-path crates/domain/Cargo.toml --test workflow_schedule_storage
cargo test --locked --manifest-path crates/domain/Cargo.toml --features workflow-role-preview \
  --lib workflow_schedule::scaling::tests -- --nocapture
PYTHONPATH=crates/native/scripts python3 qa/workflow_scaling.py \
  --native-bin "$NATIVE" --worker-config "$WORKER" --signer "$SIGNER"
PYTHONPATH=crates/native/scripts python3 qa/workflow_schedule.py \
  --native-bin "$NATIVE" --worker-config "$WORKER" --signer "$SIGNER"
```

The signed fixture exercises two nested sibling phases with one slot each under a two-slot parent. It checks a competing parent claim, listener counts, expiry alerts, stale retry refusal, ordinary claim-next skipping a capacity-blocked queue head, and original receipt replay after restart. It also exercises one shared slot across ordinary build, both review roles and integration, including concurrent claims for the last free slot. The fake clock covers exact lease expiry and tests the priority boundary under sustained arrivals.

The integrated schema 92 paired run completed in 82.50 seconds on native SQLite and 49.75 seconds on local workerd, including startup, expiry and restart. It ran the nested case on the phased coordinator and reviewed merge recovery pins. It ran the cross-stage case on the phased coordinator and ordinary staged working pins. The shared schema rewind from this candidate back to schema 25 and forward passed the 14 working-ledger checks.
