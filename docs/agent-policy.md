# Apply signed rules to a ticket

Send a signed POST request to `/rules/{id}/promote`. You need write access
to `/spec/rules/`. Use zero for the first expected revision.

```json
{
  "expected_revision": 0,
  "selector": {"file": "src/out.rs"},
  "requirements": [{"kind": "paired_file_edit", "file": "docs/out.md"}]
}
```

Use a project, phase, ticket, capability IRI, component, file or path pattern
in the selector. All specified conditions must match. A single asterisk
matches within a path segment. Two asterisks can match zero or more segments.
Declare paths in `document.affected.files` or `document.affected.paths`.
Declare components and capability IRIs in the corresponding `components`
and `capabilities` arrays. Use repository-relative paths.

Set `effective_at` and `expires_at` in Unix seconds if necessary. To retire
a rule, send a signed POST request with the current `expected_revision` to
`/rules/{id}/revoke`. An expired rule does not activate an older revision.
A comment, memory or ticket document cannot promote a rule.

Send a signed GET request to `/tasks/{id}/policy` before planning. Check
the effective revision, matched rules and requirements. Check each effect.
The default is `require`. The other value is `forbid`. Stop if the request
fails or `ready` is false. Resolve conflicts and missing permissions first.
The response combines equal obligations and lists their sources.

## Check upgrades

Run `python3 -B qa/knowledge_policy_upgrade.py native PATH` with the schema
107 native binary. For workerd, use `workerd` and a local schema 107 Worker
configuration. The test times signed reads at 1, 32 and 256 matches.
It checks refusal at 257 matches and recovery after restart and revocation.

## Require checks at task transitions

Add `lifecycle` to a signed rule to enforce checks in the project transaction.
You can omit `requirements` when the rule contains only lifecycle checks.

```json
{
  "expected_revision": 0,
  "selector": {"phase": "release"},
  "lifecycle": {
    "admission_fields": ["description", "acceptance_criteria"],
    "require_solvability": true,
    "prerequisite_tickets": ["prepare-release"],
    "required_skills": ["release"],
    "qualified_principals": {
      "release": ["79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"]
    },
    "review_criteria": ["verification", "rollback"],
    "completion_outcomes": ["fixed"]
  }
}
```

Submission saves a task and returns any `policy_warnings`. A standalone
task with warnings stays unaccepted. Fix the named fields or graph, then
accept the task. Phase admission checks every task in the request and
rolls back the batch if one fails. The graph check accepts a feasible or
conditional completion path. An unknown result or exceeded bound stops
admission when the rule requires solvability. The claim queue checks the
pinned policy, admission fields, prerequisites and qualifications for
each candidate. The admission check and graph write guard handle graph
solvability as the graph changes.

At acceptance, the server records the applicable signed rule revisions.
Claim and dispatch require this record, completed prerequisite tickets
and qualifications for the authenticated builder. An active claim or
ordinary task grant does not certify a skill. Each skill in each rule
requires the builder's exact principal in that rule's
`qualified_principals`. Use the pool worker principal for pool claims.
Task text and role names cannot certify skills.

The task policy response and successful acceptance give the
`admitted_policy` fingerprint when present. If the effective signed rules
change, an authorized task approver can POST to `/tasks/{id}/accept`
with that fingerprint in `expected_policy`. Send an empty object for
the first acceptance of a legacy task. After revocation, repeat acceptance
with the prior fingerprint to clear it. A valid lease survives
reacceptance. If the new policy requires criterion evidence, submit a fresh review
under that policy before closing the task.

For a successful independent review, include a `policy_evidence` object
in the signed disposition. Managed workflows collect this evidence at
technical approval on `/tasks/{id}/workflow/attempts/{attempt}/reviews`.
The shared `/tasks/{id}/workflow/events` route rejects `policy_evidence`.
Use an attempt-specific workflow for a ticket that requires managed
criterion evidence. Supply a nonempty evidence string of up to 2,048
bytes for each configured criterion. Include the `admitted_policy`
fingerprint in `policy`.

```json
{
  "policy_evidence": {
    "policy": "<admitted_policy>",
    "criteria": {"rollback": "Dry-run artifact reference", "verification": "Test report reference"}
  }
}
```

Completion requires evidence from the exact current review and policy.
If a policy change invalidates an earlier review, send a successor
artifact through review. The allowed completion outcomes are `fixed`,
`duplicate`, `obsolete`, `rejected` and `superseded`. Every applicable
list must allow the requested outcome. Reopening an unsuccessful
resolution remains available for recovery.

The [signed managed closeout fixture](../qa/lifecycle_policy_closeouts.py)
checks technical approval and exact closeout for preview and working
workflows. The [signed task fixture](../qa/tests/task_lifecycle_policy.rs)
covers admission, lease eligibility, policy changes and the rule limit.

## Check duplicates at submission

Use `tix add` to capture work. Use `--dry-run` to inspect the route and
the likely duplicates before a write. Review the `duplicates` field in
capture, task creation, follow-up submission and pending proposal
responses. `tix lint` includes duplicate reports by ticket ID. Lint
reports duplicate candidates as warnings and retains its field check
exit codes.

Set `lifecycle.block_duplicate_submission` to `true` in an applicable
signed rule to require duplicate reconciliation before submission.

```json
{
  "expected_revision": 0,
  "selector": {"phase": "release"},
  "lifecycle": {"block_duplicate_submission": true}
}
```

The server checks current policy in the same transaction as the write.
It checks again when a reviewer approves a follow-up. The check ranks
readable unfinished tix. Pending proposals stay in the proposal review
queue. Concurrent suggestions can stay pending until a reviewer makes
the first authorized write. It requires task read scope when a signed rule
enforces the check. The report can mark the bounded scan as truncated.
An enforced rule stops submission when likely duplicates exist or the
scan is incomplete.

Use `tix add "Finding title" --attach TICKET_ID --description "$finding"
--idempotency-key FINDING_KEY` to record evidence on an existing tix.
Attachment requires read and write access to that tix. The title,
separator, and description must fit in 16 KiB together. Repeat the key
and fields to recover the receipt. A capture replay preserves the
original write result. It omits the saved match report when task read
scope changes.
