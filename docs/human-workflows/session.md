# Plan a session

Use `plan(tasks, capacity, policy, start, options)` with the same projected
inputs as the ranker. Pass a start instant in Unix milliseconds and
reserve, rest and switching minutes. Supply any busy intervals as start
and end instants. The planner fits up to 32 suggestions from the beginning
of an available period. It stops when no task fits. Replan at the next
free period, after an interruption, or when estimates or capacity change.

Within the current allocation and priority tier the planner prefers
matching groups to reduce switching. A slot includes rest before the
task, switching, setup and actual work. Only interruptible work can
use a smaller session. Reserve minutes at the end are left untouched.
Use private depletion and recovery estimates to adjust available focus
between tasks. Replanning always starts from a fresh capacity check.

Pass the original suggestion to `respond`. A decline, deferral or
delegation decision ends that suggestion locally. Delegation still
requires separate authorization. Acceptance reserves time only. Automatic
claiming requires an explicit controller authorization for that suggestion.
The controller must bind its read and claim adapters to the authenticated
person and project and check rights at execution. It must invalidate
suggestions when permissions or capacity change. Recheck the task version
and eligibility before reserving. The shared ledger checks slot availability
under a write lock. A definitive refusal frees time. An uncertain outcome
keeps its commitment pending authoritative reconciliation by operation ID.
The controller must durably journal outbound effects before sending them.
No suggestion or local reservation proves a successful remote claim.

Run `node --test clients/human/*.test.mjs` and
`node clients/human/profile-session.mjs`. With Node 22.22.2, a 90-minute
window, two projects, half the tasks eligible, one warm-up and ten
measured plans per size, each plan selected three slots.

| Tasks | Median ms | Max ms |
| ---: | ---: | ---: |
| 100 | 0.29 | 0.56 |
| 1,000 | 1.55 | 2.47 |
| 10,000 | 15.09 | 19.94 |

For a live suggestion with an uncertain claim call `reconcile(choice,
controller)` against the same trusted controller. Its lookup must return
an authoritative result for that operation and task. An unresolved
lookup leaves the slot intact. A cleanup response means a refusal was
confirmed and only the local cancellation needs retrying.
