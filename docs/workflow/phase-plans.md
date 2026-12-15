# Create a phase from a plan

Use `tix phase preview plan.json` to validate a whole phase and see the IDs,
relationships, milestone prerequisites, and admission pins that would be
created. Review the JSON response and use its `digest` to apply the same file.

```sh
tix phase preview plan.json
tix phase apply plan.json --digest DIGEST_FROM_PREVIEW
```

Both commands accept `-` for standard input. The corresponding signed routes
are `POST /phases/plan/preview` and `POST /phases/plan`. The apply route takes
`expected_digest` in its JSON body.

## Version 1 plan

```json
{
  "version": 1,
  "operation_key": "release-2026-12",
  "phase": {"id": "release", "path": "/task/release/"},
  "tasks": [
    {
      "local_id": "ship",
      "title": "Ship the feature",
      "document": {
        "ticket_schema_version": 1,
        "issue_type": "feature",
        "acceptance_criteria": ["The signed release is available from the project."]
      }
    },
    {"local_id": "build", "title": "Build the release"}
  ],
  "relationships": [
    {"from": "ship", "kind": "depends_on", "to": {"local": "build"}},
    {"from": "build", "kind": "references", "to": {"ticket": "release-spec", "expected_version": 2}}
  ],
  "milestones": [
    {"local_id": "verify-upstream", "producer_phase": "upstream", "expected_revision": null}
  ]
}
```

Task paths are the phase path followed by `local_id` and a trailing slash.
Each local ID maps to a deterministic native ID in the response's `task_ids`.
A relationship must start at a local task. Its target can be a local task
declared anywhere in the plan or a readable existing node at the specified
version. A dependency requires a distinct task target. A reference can also
point to a readable spec or history node.

A milestone binds the new phase to an existing producer phase using the
ordinary phase prerequisite. The new phase's work is gated on that producer's
verified integration. Use the producer's current revision or `null` for an
unstarted producer. The milestone's local ID appears in the result.

Each task can specify `priority`, `workflow_digest`, and
`enrollment_issuer`. Workflow pins follow the normal package validation,
qualification, and host requirements. Packages that require a frozen
integration target have separate acceptance prerequisites and are outside
version 1 plans. A missing document defaults to an ordinary task. The server applies the built-in version 1 issue-type lint rules and
requires a non-draft document. The `tix lint --rules` file is a client-side
override. Signed project admission policy applies to every planned task
against the final graph and workflow pins. Lint failures return field-level
fixes, and policy failures return admission findings.

## Transactions, authority and retries

The phase path must name an unused task subtree. You need read access and
designated workflow approval for the destination and any enclosing phases,
write access for each new task, and read access for existing references and
milestone producers. Missing and unreadable references both return 404.

The preview runs the same writes and validation as apply and then rolls back.
Apply serializes validation and all writes in a single project transaction.
It requires a matching preview digest and checks external ticket versions,
producer revisions, and the current projected graph. If a digest is stale,
preview again and review the changes. A validation error leaves the phase,
tasks, prerequisite edges, workflow pins, and receipt unwritten.

A successful apply binds the operation key to the authorizing principal and
plan. Retry the exact plan and digest to retrieve the original result. The
same key with different plan content returns 409. Reading a stored result
still requires permission to the destination and every reference. Loss of
access can make a committed receipt unreadable. A preview can use a fresh key
any time before apply.

A plan has at most 64 tasks, 256 relationships, and 32 milestones within the
signed request size limit. Projects above the graph solver's write bounds
reject plans until the solver can establish the effect of the change.
