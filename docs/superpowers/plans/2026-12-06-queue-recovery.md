# Recover the tix queue and qualify the reviewed workflow

This extends [the durable handoff plan](2026-12-05-workflow-handoffs.md), particularly W2a through W5. Keep the live project's automatic consumers disabled throughout recovery. The coordinator assigns one fresh worker to one tix in an isolated worktree, follows its PR through review, and records its disposition. A stopped worker, a green CI result, or the existence of a PR cannot close a tix.

## 1. Recover existing work

1. Set a shared TIXOLOGY_RECOVERY_RUN_ID for each run, record the start time and stop project dispatch and its restart supervisors. Preserve credentials, branches, uncommitted files, and PRs. Record the stop switches and check for new processes after a supervision interval. The local launchers honor the operator-owned files ~/.local/state/tixology/pipeline/stop and ~/.local/state/tixology/dispatch-pr31/reviewer/stop-supervision. Stop any processes already running. Removing these files alone does not start a service.
2. Snapshot open tix, claims, dependencies, suggestions and open PR heads. Match on a recorded artifact, branch or explicit tix reference. Record ambiguous matches for investigation. Give each build, review or integration item one owner. Inspect local-only changes before assigning a replacement.
3. For the runtime foundation, continue draft PR 50. For RDF preflight, heartbeat, priority, and the evolving-intent documentation, use the existing PRs 53 through 56. Verify the exact head, tests and independent review. Apply findings with fresh workers and preserve the prior review trail. Record any ready-to-merge item for the authorized integrator.
4. Record proposed moves in the recovery ledger. Main has no per-tix stage repair API. Keep this ledger outside the service until W2d provides a dry run, scoped authorization and revision-checked repair. Record each missing artifact and the owner of its next action. Verify dev rollout and canary evidence separately where the tix requires them.
5. After execution, run `tix trace recovery-report --run-id RUN_ID` for each participant and also inspect the local recovery report. For earlier workers use the recorded start time. Match uncertain writes to server receipts before retrying.

## 2. Implement role transitions

W2a must first provide the immutable server pin, extend the typed vocabulary and guard registry, and validate a new version of the Turtle package. The table defines the reviewed workflow for this project. Each accepted transition must record the previous and new state, authenticated principal, server time, revision and required evidence. Commit the receipt, state, lease disposition and outgoing notification together. Use a stable request identity for retry.

| From | Event and evidence | Next state or action |
| --- | --- | --- |
| Design / scoped | Authorized actor accepts the phase's existing scoped members, or accepts a single tix. Record the accepted set and date. | Wait for dependencies or enter ready. Newly scoped work needs authorization. |
| Ready | Eligible builder claims atomically, then receives the tix revision and scoped intake context. | Claimed, then in progress after start. |
| In progress | Builder publishes a retrievable artifact and records its digest and exact revision. | Committed. Route to ready for review when review is required, otherwise to the configured next role. |
| Ready for review | Independent reviewer claims the artifact. | In review. Record requested changes and route to build, or attest the exact head and route to ready to push. |
| Ready to push | Integrator claims reviewed revision and confirms the remote head. | Integrating. Record target and verified merge evidence before done. A changed head returns to review. Closeout verifies the merge and records the final receipt. |
| Configured approval gate | Policy routes a specified revision to an authorized decision maker. | Waiting for approval. A scoped approve decision records authenticated principal, server UTC time and revision. Apply its configured next state once. |
| Active or queued | Authorized actor requests a hold with a reason. Active worker acknowledges a checkpoint with a retrievable artifact digest and revision. | On hold. Suppress fresh claims and onward handoffs. Record the resume stage. An explicit authorized forced stop fences the previous lease. |

Retain the package's independent ontology review for proposed ontology edits and its closeout step. A tix may be committed before a reviewer is available. A retryable dispatch event advances that exact committed revision to the single role specified by policy. Persist its outstanding event so a restart can dispatch it. A build-start event moves claimed work into progress.

A hold request on active work keeps the lease and consumes its slot until acknowledgment or expiry. Expiry during a pending hold records the last verified checkpoint and enters on hold with a "checkpoint unconfirmed" reason. A held tix has no active lease and consumes no slot. Resume requires a new role-specific claim.

The current project requires technical review and has **zero tix approval gates**. Preserve suggestion approval as its own operation. A workflow may add a tix approval gate later. Reject stale approval after revision changes and record an explicit return path for rejected work. Resume from hold only after rechecking the current revision, scope, prerequisites and role. A late heartbeat or completion from a fenced lease cannot advance the tix.

## 3. Deliver in dependency order

- **W2a** — Finish validated pins, typed transitions and trusted evidence adapters on the existing runtime branch. Test stale revisions, denied actors and legacy mutation paths.
- **W2b** — Install immutable catalogs, record update consent and require authorized project activation for new tix. Verify old pins survive an upgrade and rollback.
- **W2c** — Implement commit, handoff, independent review, optional approval and hold/resume. Test the role boundary before writing each handler. Race two claimers and duplicate transition requests. Require a single receipt and a single next owner.
- **W2d** — Use one eligibility decision for ready, claim by ID, claim-next and watch. Recover an expired reviewer or integrator into the same role. Reconcile a merge after the integrator crashes, including a changed head, stacked PR, partial coverage and wrong target. Test a second reconciliation pass changes zero rows. Require authorized, cycle-free covered-by decisions. Replay #34, stacked #35 and the #40 covered tix.
- **W3** — Enforce atomic phase capacity across all active roles, preserve downstream capacity under sustained build arrivals, and test configured aging bounds with a fake clock.
- **W4** — Persist notification cursors, wake role listeners on commit and resnapshot after a replay gap. Surface time in stage and eligible work without a listener. Keep lease expiry distinct from task progress. Feed review, push and suggestion counts to the coordinator separately.
- **W5** — Replay the project workflow on SQLite and local workerd. Run one request-changes loop and interrupt each role immediately before and after its handoff. Repeat with an optional approval gate and hold during build. Assert exact revision continuity, one integration, zero duplicate builds and zero project tix approval requests. Record queue size, event-to-claim time (p50/p95), missed notifications, lease recoveries and retry outcomes.

For each slice, run the failing behavior test first, implement it, run the same suite on both hosts and obtain Claude review of the tested head. Record evidence on the tix and reconcile the specification and history graphs. Test reviewer independence across delegated descendants, required child review even after phase review, and stale downstream approval on input change. Keep independent product work in its own PR.

### Plugin conformance and proof pilot

W2b owns the activation check. W2c owns the handoff fixtures. W5 runs them for every shipped or user-supplied workflow package and harness plugin before managed activation. Each package must declare its states, roles and boundary fixtures. Run the same fixtures on its deterministic Rust transition logic and each supported host adapter. For every handoff, complete one happy path and inject worker death before commit, after commit before reply, and after notification before claim. Replay from a fresh process. Inject disconnect, duplicate delivery, stale revisions and expiry. Exercise optional gates both enabled and disabled. The gate compares state, exact revision, successor role, queue membership, and evidence and receipt counts. An unqualified package remains ineligible for managed activation.

W5 owns the Lean pilot after W2a provides typed transition rules. In the pilot, model a bounded transition kernel with explicit inputs, logical time, lease generation and request identity. Try proofs for unique next role, stale-lease exclusion and idempotent replay. Generate traces from the same package used in the Rust tests and compare both implementations. Record assumptions about durable transactions, authentication and remote artifacts. Decide whether to extend proof coverage based on counterexamples, drift and maintenance cost. A model theorem by itself does not prove the production Rust or plugin.

## 4. Controlled restart

Before another full workflow trial, account for every tix in the recovery snapshot. Each must have verified completion, a single responsible role with a retrievable artifact, or an explicit scoped, dependency or hold reason. Compare live queue membership with the reconciliation preview. After the coordinator and user select the trial window, start reviewers and integrators first, then one builder on a small accepted tree. Confirm reconnect replay and measure handoff delay before restoring the broader pool. Require zero missing handoffs, duplicate builds, excess leases and unresolved uncertain writes across the fixture. Record the W5 latency baseline on the same workload and investigate any trial p95 above that baseline before expanding.
