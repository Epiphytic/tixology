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

Among non-aged candidates, integration ranks before review and review before build. Within a stage, a started owning phase ranks first, followed by earlier task acceptance and canonical path. Once an eligible candidate has waited for the configured threshold, it enters the oldest-first cohort ahead of younger work, ordered by the recorded queue time, acceptance and path. Continued new arrivals cannot overtake that cohort. Live leases, blocked prerequisites and unauthorized candidates are excluded before ranking. Ranked dispatch uses this order. A named manual lease claim still checks capacity and retry limits. Manual claims can consume capacity ahead of the ranked queue. The ordinary unpinned queue keeps its existing priority order and skips tasks blocked by phase capacity.

A signed `POST /phases/PHASE/schedule/listeners` records an actor's listener heartbeat with `stage` and `seconds`. Stages are `build`, `review` and `integration`, and heartbeat lifetimes are 1–300 seconds. Idle reports count current registrations separately from lease holders. The server checks the separate workflow grants when a listener claims work. The retry threshold stops a new staged claim for the affected role after consecutive unsuccessful expiries. An operator can review the alert and raise the applicable retry policy within its bounds before retrying.

## Local verification

Build both hosts with `workflow-role-preview`, the working roles flag, and the exact phased coordinator and reviewed merge recovery qualifications described in the [package guide](phased-coordinator.md) and [merge recovery guide](w2d-merge-proofs.md). Use a disposable signer and local workerd configuration with a prebuilt shim. Run the fake-clock and storage checks from the repository root.

```sh
cargo test --locked --manifest-path crates/domain/Cargo.toml --features workflow-role-preview \
  --lib sustained_build_arrivals_keep_downstream_and_older_unstarted_work_serviceable
cargo test --locked --manifest-path crates/domain/Cargo.toml --test workflow_schedule_storage
PYTHONPATH=crates/native/scripts python3 qa/workflow_schedule.py \
  --native-bin "$NATIVE" --worker-config "$WORKER" --signer "$SIGNER"
```

The signed fixture exercises two nested sibling phases with one slot each under a two-slot parent. It checks a competing parent claim, listener counts, expiry alerts, stale retry refusal, ordinary claim-next skipping a capacity-blocked queue head, and original receipt replay after restart. It also exercises one shared slot across ordinary build, both review roles and integration, including concurrent claims for the last free slot. The fake clock covers exact lease expiry and tests the priority boundary under sustained arrivals.

The integrated schema 92 paired run completed in 82.50 seconds on native SQLite and 49.75 seconds on local workerd, including startup, expiry and restart. It ran the nested case on the phased coordinator and reviewed merge recovery pins. It ran the cross-stage case on the phased coordinator and ordinary staged working pins. The shared schema rewind from this candidate back to schema 25 and forward passed the 14 working-ledger checks.
