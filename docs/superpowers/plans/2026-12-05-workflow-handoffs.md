# Durable workflow handoffs and parallel phase scheduling

A builder can leave a finished patch behind when its lease expires. Preserve the work stage, its evidence and the role responsible for the next action across worker exits. The following slices describe planned server and CLI behavior. The dependency-review skill can be used with the existing CLI.

### 1. Persist acceptance and phase gates

- [ ] Extend shared task storage and domain operations with scoped and accepted work, an audited acceptance time, phase membership and phase prerequisites. Preserve existing eligible tickets on upgrade. Make repeated acceptance idempotent. Define authorized phase acceptance separately from a worker claim.
- [ ] Inherit phase gates for member tasks. Default each prerequisite to verified integration. Permit an authorized, audited override per edge at review approval for a pinned revision. Reject dependency cycles. On revision change, block new claims relying on the stale approval and notify affected active claimants.
- [ ] Exercise explicit task dependencies and inherited gates together on SQLite and workerd. An earlier creation date must never substitute for acceptance.

### 2. Make handoffs durable

- [ ] Model scoped, ready to build, building, ready for review, in review, ready to push, integrating and done. Atomically record each handoff, release the old lease, retain exact revision and artifact location, and publish an event. A standby agent on another host must be able to retrieve the patch. Reject stale generations and make replay idempotent.
- [ ] Separate build, review and integration authority. Enforce independent review for required workflows and record reviewer, evidence and reviewed SHA. Changes requested go back to build with findings. A replacement patch needs fresh approval. A phase review can cover its child integration evidence.
- [ ] Recover an expired lease into its own role queue. Recover an interrupted integration by verifying the remote PR and merge SHA before retrying. Honor branch protection and repository merge authorization. Test simultaneous claims, worker death before and after every handoff, a changed head and duplicate delivery.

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

### Review acceptance cases

- [ ] Existing eligible work gets a common upgrade acceptance timestamp. Newly added tasks in an accepted phase remain scoped until an authorized actor accepts them, individually or as an explicit batch.
- [ ] Require a retrievable, digest-verified artifact before committing a handoff. At merge, compare-and-swap on the approved PR head. A changed head needs fresh review. Require a reviewer principal independent of the builder and its delegated children. Phase evidence cannot waive a required child review.
- [ ] Producer abandonment or failed integration suspends an approval-based release. When a previously accepted input changes, mark affected downstream approvals stale and require revalidation before integration.
- [ ] Exercise sustained build arrivals while review, integration and older unstarted work are waiting. Give downstream stages capacity as slots open, provide a bounded aging policy and alert on repeated expiry with configurable retry limits. Count idle listeners separately. Publish the bounds and test them with a fake clock.
