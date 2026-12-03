# Agent task loop

A supervisor grants a new agent access to a task by its public key. Each agent keeps its own secret. A task lease starts on claim, so creating and assigning a subtask does not run down its lease while the child is starting up.

## Assign a child

With the CLI configured for the lead agent and a project already bootstrapped, create a parent task and hand off a direct child. Substitute a child Nostr public key in the second request.

```sh
tixology request POST /nodes --json - <<'JSON'
{"id":"parser","path":"/task/parser/","title":"Implement parser"}
JSON

tixology handoff - <<JSON
{
  "idempotency_key": "csv-assignment-1",
  "parent_id": "parser",
  "task": {"id":"csv","path":"/task/parser/csv/","title":"Parse CSV"},
  "assignee": "$CHILD_PUBKEY",
  "grants": [
    {"id":"csv-work","parent_id":"root-task","branch":"/task/parser/csv/","actions":["read","write","claim"]},
    {"id":"csv-context","parent_id":"root-spec","branch":"/spec/formats/csv/","actions":["read"]}
  ]
}
JSON
```

Task creation, assignment, and all requested grants commit together. A retry can reuse the same idempotency key and request bytes with a fresh signature. Change the idempotency key for a different operation. The child can use its own grants as parents to assign work under `/task/parser/csv/` and pass on the relevant spec context.

## Work a lease

The assigned child runs the following with its own signing key. The example uses jq to extract the token. Protect the token alongside the agent secret.

```sh
tixology ready
lease=$(tixology claim csv --lease-seconds 120)
TIXOLOGY_LEASE_TOKEN=$(printf '%s' "$lease" | jq -er .token)
export TIXOLOGY_LEASE_TOKEN
tixology heartbeat csv --lease-seconds 120
tixology complete csv
unset TIXOLOGY_LEASE_TOKEN
```

`claim-next` combines selection and checkout. The server selects eligible tasks in path order, checks dependencies, and verifies branch permissions. Renew before the deadline. Expiry and reassignment invalidate the token. A later claim returns a fresh one. Revoking a grant or key, or recovering the project roots, releases affected leases immediately when the owner loses claim access. Another live claim grant covering the task keeps the lease active.

When editing a specification or appending history on behalf of a task, include `task_id` and `lease_token` in the mutation. The server checks the task lease and the permission on the destination branch in the same transaction.

An authorized parent can reassign a task with `tixology reassign csv "$NEW_ASSIGNEE_PUBKEY"`. Reassignment cancels its lease and revokes every grant issued by that task’s handoff, including spec and history grants and their descendants. Independent grants stay valid. Give the new assignee claim access before they claim the task. Completion ends the lease and preserves the handoff grants.
