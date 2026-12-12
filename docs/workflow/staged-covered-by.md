# Record phased task coverage

An independent reviewer can record that one phased task covers another before
the covered task starts building. Both tasks need the same immutable phased
coordinator pin and the same accepted owner captured when they were pinned.
The decision names both effective work revisions and the full sorted coverage
requirements from the covered task. A pending work revision suspends the
approval. A change to either effective revision makes it stale.

A project administrator designates a nondelegable approval grant at the
exact covered task path. The reviewer also needs read access to both tasks.
The existing signed routes accept the designation and decision.

- `POST /tasks/{covered}/coverage-authority` accepts `grant_id`.
- `POST /tasks/{covered}/coverage` accepts `grant_id`, `covering_task_id`,
  `covered_revision`, `covering_revision`, `requirements`, `decision`,
  `previous_event_id`, `idempotency_key`, `workflow_digest`, and
  `owning_phase_id`. The last two bind the exact staged scope.
- `GET /tasks/{covered}/coverage` shows decisions, current status, and any
  settlement to a reader authorized for the related task.

Use `approve` or `reject` for the first decision and `reopen` with the
previous event ID before a new decision. Reusing the same key and exact
request recovers the original receipt under current read and approval
authority. Revoking the grant fences new decisions and replay. The recorded decision
continues to apply while its task scope and evidence remain current. The
reviewer and their grant lineage must be independent of the work on both
tasks. Coverage blocks the builder claim while the approval is active.
Partial requirements, dependency cycles, and coverage chains are rejected.

The covering task's signed closeout settles the approval once, in the same
transaction, after verifying the exact integration and closeout chain.
The settlement completes the covered task and names the signed coverage
decision and covering closeout. It does not create a builder lease or a
synthetic integration receipt for the covered task. If revisions or
prerequisites have changed, or the reviewer later participates in the
covering workflow, the covering task can close while the other task remains
open for investigation.

Run the signed fixture with a local preview native binary and workerd bundle.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/workflow_staged_covered_by.py \
  --native-bin "$NATIVE" --worker-config "$WORKER_CONFIG" --signer "$SIGNER"
```
