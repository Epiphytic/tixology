# Worker lifecycle and recovery

[Initiative plan](../2026-12-13-composable-workflows-and-federation.md) · Phases A to C · [Measurement](optimization.md)

## Assign a role before starting the host

Keep a supervisor alive while the model process is idle or absent. A physical
slot can change roles between assignments. Keep an independent record of the
worker and its past participation. A fresh key or conversation cannot remove
a builder from the list of contributors to an artifact.

The supervisor requests one eligible assignment. Bind it to the project,
workflow digest, role, signer, ticket, revision, claim generation, session
and workspace. Use the current enrollment mechanism to obtain the minimum
temporary authority. Never put signing credentials in a checkpoint or prompt.

Every hook and mod checks for a supervised launch before it reads project
state. With no assignment, return immediately. Do not open a database,
record a trace, request a credential, change a prompt or contact Tixology.
A claimed but invalid assignment stops the managed action. Report the reason
to the supervisor. Never attach to another session by path or ticket ID alone.

Use a role-scoped listener and a blocking wait. Preserve the existing phase
limits, aging and dependency rules. Favor eligible recovery and downstream
integration and review over new starts. Account for release and deployment
roles explicitly. Recheck authority and reserve capacity atomically when
claiming. A wakeup is a hint. It grants no right to execute.

## At a Stop event

The hook records a turn and requests a decision. The supervisor waits for a
durable receipt before it resets the session. Key a decision by assignment,
generation and turn. Replay the same decision for a duplicate event.
Read authoritative workflow state again before the next action.

| Observed state | Supervisor action |
| --- | --- |
| Same eligible claim, progress and budget remain | Save the checkpoint. Compact by default. Confirm the host completed the reset and continue the same checkout. |
| Same claim after process death | Recover the receipt and validate checkout ownership. Start fresh with the checkpoint. |
| Review, approval or merge required | Commit the handoff and release the execution lease. Verify the next role can see the work. Keep the artifact available. |
| Rework requested | Start a fresh session with the new revision, exact findings and prior evidence. |
| Complete | Confirm closeout, release capacity, remove eligible scratch resources and wait for the next assignment. |
| Missing acknowledgment, stale claim or unknown external effect | Reconcile before retry. Preserve the checkout and outbox. Raise one incident if the result remains uncertain. |
| No eligible work | End the model session. Wait for an event without spending model tokens. |

When the next ticket or role differs, start a fresh context by default.
Keep the reset policy configurable. Always isolate project and authority
boundaries. A handoff releases the current role's capacity without putting a
ticket that awaits review back into the build queue.

The checkpoint records accepted work, remaining objectives, branch, commit,
worktree state, tests, evidence references, blockers, ontology references,
budget use and suggested next action. The next worker validates all references.
Only the signed transition determines which actions are allowed.

## Host adapter contract

Support start, stop notification, reset request, reset acknowledgment,
resume, heartbeat, cancellation and exit reconciliation. Report capabilities
per installed version. Test the host with both ordinary and managed sessions.

| Host | First qualification |
| --- | --- |
| Codex | Exercise bound intake and the supported session controls. Verify a new thread cannot read the previous ticket context. |
| Claude Code | Use the Stop hook for delivery. Test a worker-only mod for in-session compact or clear when the hook cannot perform it. |
| OpenCode | Add an adapter. Verify completion of a queued compaction before the next prompt. |
| Antigravity | Extend turn reporting. Distinguish an actual stop from a continuation triggered by a previous hook. |

If a reset cannot be confirmed, terminate the old session safely and start
fresh from the accepted checkpoint. If the project requires an unavailable
capability, hold the assignment with a diagnostic. Never silently continue
with the previous conversation.

## Bound retries and ticket creation

Use a root budget shared across child tickets, retries, roles, supervisors
and restarts. Reserve before dispatch. Settle actual usage against the
reservation. Reconcile incomplete reports before reusing capacity. Treat
missing usage as unknown. Use explicit time and attempt ceilings when cost
telemetry is incomplete.

Suggested initial limits are three implementation attempts, three review
cycles, two infrastructure retries, five automatic children and depth three.
Set token, elapsed time and monetary limits per project. A stop without
measurable progress permits one diagnostic continuation. If the same state
recurs, suspend the attempt. Heartbeats and repeated comments do not count
as progress. Examples of progress include a new tested diff, a newly
reproduced failure and an accepted handoff.

Route a local correction to the existing builder task. Create one child
for an independent defect, separate children for independent findings, or
a proposal for a systemic change. Fingerprint the root, capability, phase,
finding class and normalized finding identity. Append repeat evidence to
the existing incident. Enforce uniqueness and budget reservation in one
transaction. Record the source revision separately to track recurrence.

Test a supervisor crash on each side of handoff, two competing claimants,
a stale receipt from a retired generation, a user cancellation and a
repeated stop without progress. Verify that useful work survives. Remove a
worktree only after checking its contents, final PR head, merge receipt and
live users. Record a reason and cleanup owner for each retained resource.

### Qualify a root budget

Configure the preview budget on a root task before its next working-role
claim. A project administrator signs `POST /tasks/ROOT/workflow/budget`.
The budget applies to the root and descendants by task path, across owning
phases. It cannot overlap another root budget. Wait for existing leases under
the root to retire before opting in. Existing work outside a budget stays on
its current workflow.

Set the build attempts, review cycles, integration attempts, retry limit,
child count and maximum child depth. A review cycle counts one task revision
across both reviewer roles. A new lease for the same role and revision also
consumes one retry. Set total and per-claim tokens, cost in millionths of the
project currency, and seconds. The host reserves all three amounts in the
same transaction as the signed role claim. A renewal cannot extend past the
original time reservation. A resumed or replayed claim adds no reservation.
The budget never changes which role or grant can claim work.

Send a usage report to `POST /tasks/TASK/workflow/budget/settlements` with the
lease event, generation, operation key and evidence digest. A current root
writer can record the report. Use null usage when the report is incomplete.
The original charge remains until the exact lease has retired and actual
usage is known. Record the measured amount even if it exceeds the
reservation. An overrun can stop new claims. A repeated settlement operation
returns the original receipt to a caller with current authority.

Send verified independent findings to
`POST /tasks/TASK/workflow/budget/findings`. Use the same operation key to
recover a lost response. Supply the capability, phase, class, finding identity,
source revision, evidence digest and child title. The host reserves one child
slot and records one unaccepted child, or records the incident without a child
when it reaches the count or depth limit. Another observation of the same
finding adds its evidence. Child creation does not promise build capacity.
Keep local corrections on the original task. Use the proposal route for
systemic changes.

Send a Stop to `POST /tasks/TASK/workflow/budget/stops` with the lease event,
generation, turn and evidence digest. Only current scoped authority can
record a new Stop on a live lease. A root writer can attest verified progress
such as a tested diff or a reproduced problem. Heartbeats and duplicate
evidence cannot count as progress. The host permits one diagnostic at the
same task revision and role, even if the lease changes. A repeat retires the
lease and records one escalation. It does not return unsettled budget.
Keep the checkout and outbox available for recovery. Use
`POST /tasks/TASK/workflow/budget/retention` to record a retained resource,
its cleanup owner, reason and evidence digest. Use the separate worktree
cleanup checks before any removal.

Run `PYTHONPATH=crates/native/scripts python3 -B qa/workflow_budget.py native`
or replace `native` with `worker`. The preview release checks run both.
The Lean check compares the Rust budget and Stop rules with an independent
model. The proof covers budget arithmetic and the repeated Stop decision.
The signed host tests cover storage and role admission.
