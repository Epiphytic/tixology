# Durable workflow handoffs and parallel phase scheduling

A builder can leave a finished patch behind when its lease expires. Preserve the work stage, its evidence and the role responsible for the next action across worker exits. The following slices describe planned server and CLI behavior. The dependency-review skill can be used with the existing CLI.

### 1. Persist acceptance and phase gates

- [ ] Extend shared task storage and domain operations with scoped and accepted work, an audited acceptance time, phase membership and phase prerequisites. Preserve existing eligible tickets on upgrade. Make repeated acceptance idempotent. Define authorized phase acceptance separately from a worker claim.
- [ ] Inherit phase gates for member tasks. Default each prerequisite to verified integration. Permit an authorized, audited override per edge at review approval for a pinned revision. Reject dependency cycles. On revision change, block new claims relying on the stale approval and notify affected active claimants.
- [ ] Exercise explicit task dependencies and inherited gates together on SQLite and workerd. An earlier creation date must never substitute for acceptance.

### 2. Make handoffs durable

#### 2a. Describe workflow options as versioned Tixology plugins

Live tix `workflow-handoffs-2a` · Beads `tixology-knf.2.1`.

W1 shipped in [#34](https://github.com/Epiphytic/tixology/pull/34). Deliver 2a through 2d in order before enabling generic claimers on a managed queue. These are proposed features. Today the host skills describe procedures in prose.

- [ ] Define a small RDF vocabulary and closed validation rules for a workflow ID and version, initial and terminal states, roles, events, guards, required evidence, permitted adapter operations and next states. Start with finite, typed guards from a registry shared by the Rust CLI and both service hosts. Require one outcome per state, role and event for any valid input. Reject ambiguous rules, dangling references, unreachable required stages, unknown operations and automatic transition cycles. Bound evaluation and graph size. Keep discretionary decisions, such as a reviewer accepting a patch, explicit signed inputs.
- [ ] Ship inspectable Turtle packages for predetermined tix trees and dynamic suggestion/approval pools. Model phase dependency review, independent ontology review, worktree enrollment, tix review, integration and terminal closeout as reusable steps. Inventory existing skills, hooks and task-loop options, map each to a package, adapter or human decision, and test the mapping before retiring duplicate procedural text. Skills should teach users how to author and validate a workflow and teach agents how to request the next permitted action.
- [ ] Bind each accepted tix to an immutable validated workflow digest on the server. The scoped server response identifies the active state, allowed event, responsible role, required evidence and reason a guard failed. CLI and host adapters render this response. Verify permissions, phase gates, lease generation, tix revision and independent review on every transition. Installing a local package cannot confer project authority or replace project policy. A client missing the matching adapter must explain which step it cannot run.
- [ ] Test equivalent Turtle serializations, ambiguous guards, denied grants, malicious tool identifiers, parallel events and stale clients. Feed the same event log to SQLite and local workerd and require identical state and queue membership. Record package digest, transition identity and evidence references for replay. Keep secret values and private lease material out of both packages and traces.

#### 2b. Install, select and update workflow packages with user consent

Live tix `workflow-handoffs-2b` · Beads `tixology-knf.2.2`.

- [ ] Include the official package catalog with the attested CLI release and install it under user-global configuration on first setup. Support offline operation. Keep shipped versions immutable, preserve user-authored Turtle packages in a separate namespace, and resolve project selections once into explicit version/digest pins inherited by worktrees. Reject identifier collisions and incompatible engine versions with actionable diagnostics. Define a declarative binding from a tool operation to a registered adapter with typed arguments; new executable adapters require separate installation and consent.
- [ ] Offer automatic updates during interactive setup. Show publisher, package scope and what future upgrades may activate. Silence, declining, and unattended setup leave automatic activation off. Persist inspectable, revocable consent per source. With consent, CLI upgrades validate and atomically install compatible workflow updates for future selections. Changed publisher, new tool permissions, incompatible rules, or broader effects require fresh consent. Repositories cannot grant user consent. Preview differences, pin, update manually and roll back offline. A failed upgrade must leave the last valid version usable.
- [ ] Scoped project administrators explicitly activate a validated digest for new tix. Existing tix retain the original rules, including across CLI upgrades, worker replacement and restart. An explicit, authorized migration must map the current stage and preserve completed reviews and evidence or require re-review. Retain packages while any tix or replay references them.
- [ ] Test fresh install, unattended upgrade, opt-in, decline, revocation, custom package preservation, permission expansion, interrupted writes and rollback using temporary config directories. Start two different CLI versions on the same tix and prove both honor its server pin. Show custom workflow creation, validation, installation and selection end to end without editing the host skill.

#### 2c. Persist role handoffs and evidence

Live tix `workflow-handoffs-2c` · Beads `tixology-knf.2.3`.

- [ ] In the official reviewed-build package, model scoped, ready to build, building, ready for review, in review, ready to push, integrating and done. Atomically record each handoff, release the old lease, retain exact revision and artifact location, and publish an event. A standby agent on another host must be able to retrieve the patch. Reject stale generations and make replay idempotent.
- [ ] Separate build, review and integration authority. Enforce independent review for required workflows and record reviewer, evidence and reviewed SHA. Changes requested go back to build with findings. A replacement patch needs fresh approval. A phase review can cover its child integration evidence.
- [ ] Recover an expired lease into its own role queue. Recover an interrupted integration by verifying the remote PR and merge SHA before retrying. Honor branch protection and repository merge authorization. Test simultaneous claims, worker death before and after every handoff, a changed head and duplicate delivery.

<a id="2d-reconcile-merges-and-work-covered-by-another-ticket"></a>

#### 2d. Reconcile merges and work covered by another tix

Live tix `workflow-handoffs-2d` · Beads `tixology-knf.2.4`.

- [ ] Use the same durable state for ready, watch and claim, including explicit claims. A successful builder handoff atomically stores a retrievable artifact, tix revision and PR head and removes the tix from the build queue. A lost response, terminated builder or expired reviewer lease must resume the responsible stage. Comments remain informational.
- [ ] Record the expected repository, target branch and reviewed head at integration. After a GitHub merge, an authorized integration worker verifies the remote evidence and commits the merge SHA and final tix state together. Handle manual authorized merges, supported GitHub merge methods, stacked PRs, a lost callback and a crash immediately after merge. Reconcile from a durable cursor on startup and periodically. Validate the actual reviewed change reached the intended target before releasing dependents. Conflicting or unverifiable evidence goes to the integration queue for investigation.
- [ ] Add a scoped, audited “covered by” relation. An authorized reviewer identifies the exact requirements covered and the covering tix revision. Disallow cycles, cross-boundary disclosure and closure on partial coverage. Remove fully covered work from builder eligibility once accepted, and settle it exactly once when the covering tix has verified completion. Surface rejected, reopened or changed coverage for a new decision.
- [ ] Replay three regressions from the live project. For W1 (#34) and stacked A1 (#35), let the builder exit after handoff, delay integration and merge remotely while the worker is down. For `transparent-cli-approval-recovery`, complete its broader covering tix `cli-transient-recovery` (#40). Assert zero second build claims, one auditable closeout per tix and consistent ready/watch results after restart. Run repair in preview mode on existing tix; require scoped authorization and verified evidence before changing live state.

### 3. Schedule inside bounded phase capacity

- [ ] Rank eligible work by started phase first, then earlier acceptance, then a stable path tie-break. Set the started marker on the first successful claim. Apply permissions, assignment, dependencies and state before ranking.
- [ ] Treat the configured parallelism hint as a hard cap on concurrently leased agents across build, review and integration. Idle listeners consume no slot. Reserve stage and applicable enclosing phase capacity atomically. Release capacity on transition, expiry and completion. Test contention for one slot, nested limits and independence across sibling phases.

### 4. Dispatch workers and supervise queues

- [ ] Extend CLI watches and claim-next with stage and task/phase selection. Atomically claim against the same eligibility query used for listing. Provide snapshot plus cursor-based replay, scoped filtering, reconnect/deduplication and an explicit resync when a cursor is too old.
- [ ] Have the plugin launch independent standby Claude phase reviewers, integration workers and build workers. Match credentials to the role. Preserve current claims on restart. Report expired claims, failed artifact delivery, queues with aging tickets, and stale approvals to the coordinator. Record a repair action against the ticket.
- [ ] Apply the phase-dependency-review skill before high fan-out. Its proposals require the ordinary acceptance process. Test that an independent pair stays parallel, a consumer waits for integration by default, and a revision-bound override releases only its intended consumer.

### 5. Qualify and roll out

- [ ] Run fresh Codex and Claude sessions against SQLite and local workerd. Kill a builder at handoff, restart a disconnected reviewer, reject once, approve a replacement, and interrupt integration after remote merge. Require one final merge record and no duplicate build or escaped phase limit.
- [ ] Measure claim latency and query work across queue sizes, parallel claims and reconnect replay. Record commands, workload, version and results. Review each slice and fix with Claude. Update both ontologies, install the tested plugin locally and verify the live dev workflow before declaring the rollout complete.
- [ ] Refresh the installed plugin, then start fresh Codex, Claude Code and supported Antigravity adapters against the same pinned workflow. Compare allowed actions and receipts through rejection, revision, approval and integration. Capture latency, transitions per tix, missed or duplicate dispatch, reconciliation lag and failed adapter calls. During rollout, alert on an integrated PR with an open build tix and on aged handoffs without a responsible listener.

### Review acceptance cases

- [ ] Existing eligible work gets a common upgrade acceptance timestamp. Newly added tasks in an accepted phase remain scoped until an authorized actor accepts them, individually or as an explicit batch.
- [ ] Require a retrievable, digest-verified artifact before committing a handoff. At merge, compare-and-swap on the approved PR head. A changed head needs fresh review. Require a reviewer principal independent of the builder and its delegated children. Phase evidence cannot waive a required child review.
- [ ] Producer abandonment or failed integration suspends an approval-based release. When a previously accepted input changes, mark affected downstream approvals stale and require revalidation before integration.
- [ ] Exercise sustained build arrivals while review, integration and older unstarted work are waiting. Give downstream stages capacity as slots open, provide a bounded aging policy and alert on repeated expiry with configurable retry limits. Count idle listeners separately. Publish the bounds and test them with a fake clock.
