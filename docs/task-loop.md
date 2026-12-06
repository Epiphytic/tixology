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

## Predetermined workflow

Use a predetermined workflow when the lead already knows the deliverables and their dependencies. Create the tickets and add `depends_on` edges before starting the workers. A dependent ticket becomes eligible after its prerequisites finish. A worker can read a project without being allowed to claim every ticket in it.

An authorized lead can give a fresh identity one assigned ticket. In this example the existing parent is `parser` at `/task/parser/`.

```sh
printf '%s\n' '{"id":"csv","path":"/task/parser/csv/","title":"Verify CSV quoting"}' |
  tix subagent new --operation assign-csv --parent parser --tix - --newkey \
    --nogrants --identity-out "$PWD/csv-worker.json"
TIXOLOGY_IDENTITY_FILE="$PWD/csv-worker.json" tix claim-next
```

An assigned child normally receives read on the project's task, spec and history trees and write and claim on its ticket subtree. The issuing identity needs delegable access for each of those rights. `--nogrants` makes every issued grant nondelegable. The identity file pins a keychain profile to its public key. If a launcher supplies both a profile and a pointer, they must agree. The operation name makes an interrupted provisioning request retryable with the same inputs. To revoke this issuer's provisioning grants for the worker, use `tix subagent revoke PUBLIC_KEY`. The authority chain determines which descendant grants lose effect.

## Dynamic worker pool

Use a dynamic pool when agents discover follow-up work as they go. The lead creates a parent task, for example `parser`, and keeps it assigned to the lead. A proposer can have `read` and `suggest` on that subtree. A reviewer can have `read` and `approve`. A worker waiting to execute tickets needs overlapping `read` and `claim`. Add read on the relevant spec and history branches to give workers project context.

```sh
tix subagent new --operation parser-proposer --nogrants \
  --grant read:/task/parser/ --grant suggest:/task/parser/ --identity-out "$PWD/proposer.json"
tix subagent new --operation parser-reviewer --nogrants \
  --grant read:/task/parser/ --grant approve:/task/parser/ --identity-out "$PWD/reviewer.json"
tix subagent new --operation parser-worker-1 --nogrants \
  --grant read:/task/parser/ --grant claim:/task/parser/ \
  --grant read:/spec/ --grant read:/history/ --identity-out "$PWD/worker-1.json"
```

Repeat the worker command with a distinct operation name and pointer for each worker. Each worker may wait with its own signer:

```sh
TIXOLOGY_IDENTITY_FILE="$PWD/worker-1.json" tix next-task --wait
```

A worker that discovers a follow-up can propose it even when it cannot delegate. Read the parent's current version first. This example assumes version 1.

```sh
printf '%s\n' '{"kind":"follow_up","parent_id":"parser","expected_version":1,"id":"unicode","title":"Verify Unicode delimiters"}' |
  TIXOLOGY_IDENTITY_FILE="$PWD/proposer.json" tix suggest -
TIXOLOGY_IDENTITY_FILE="$PWD/reviewer.json" tix approvals list --wait
TIXOLOGY_IDENTITY_FILE="$PWD/reviewer.json" tix approvals show PROPOSAL_ID
TIXOLOGY_IDENTITY_FILE="$PWD/reviewer.json" tix approve PROPOSAL_ID
```

Approval creates an unassigned ticket. The lead can assign it with `tix reassign unicode PUBLIC_KEY`, or allow an eligible worker to claim it. To guarantee a particular assignee, keep competing workers outside that claim scope until assignment. Open `tix approvals` in a terminal to inspect and act on pending proposals interactively. Writers can also approve changes on their writable targets. The proposer and reviewer must use different identities.

### Continuous ontology review

Start a reviewer with a separate signer and scoped read and approve grants
before dispatch. Workers need read and suggest on the affected spec paths.
A worker gets the complete source graph and version together, prepares a full
Turtle replacement with evidence, and sends an `ontology_edit` with
`tix suggest`. Use `/spec/repository/` and source `specification` for this
repository. Keep planned assertions distinct from verified, integrated behavior.
[Worker proposal and request limits](../integrations/agent-turn/skills/phase-dependency-review/SKILL.md#worker).

A reviewer repeatedly waits with `tix approvals list --wait`, examines each
page, and inspects each proposal with `tix approvals show PROPOSAL_ID`.
Verify the full graph diff and current evidence before approving or rejecting.
On disconnect, refresh the queue and verify any uncertain decisions against
the audit. A stale proposal needs a refreshed graph, a new proposal and a
fresh review. The coordinator watches reviewer liveness, active claims and
overlapping work until decisions and merge evidence are reconciled. The
repository's reviewed Turtle files govern publication.
[Reviewer procedure](../integrations/agent-turn/skills/phase-dependency-review/SKILL.md#independent-reviewer),
[coordinator procedure](../integrations/agent-turn/skills/phase-dependency-review/SKILL.md#coordinator).

### What workers receive

`claim-next` and `next-task` first resume the same signer's authorized live claim in the project. A resumed ticket carries a status-verification reminder. An empty queue returns JSON `null`; adding `--wait` keeps the process available over an authenticated WebSocket. Queue notifications trigger a fresh authorized claim or review query. Multiple workers racing for a ticket can produce one successful claim.

Place project specs under `/spec/project/` or `/spec/repository/` and rules under `/spec/rules/`. Link tickets and specifications with `references` edges. Context follows readable references, deduplicates cycles, and includes relevant recorded decisions. A worker can learn its effective permissions and inspect its ticket's recorded turns via `tix request GET /tasks/TICKET_ID/turns`.

### End-of-turn updates and cleanup

Install the [agent turn plugin](../integrations/agent-turn/README.md) and start workers through its launcher. Use a fresh binding path with `tix claim-next --turn-binding FILE`; the file carries the project, ticket and public claim reference. The lease token is saved in the OS keystore. For a long-running task, `TIXOLOGY_TURN_BINDING=FILE tix heartbeat TICKET_ID --lease-seconds 900` renews the lease and its local expiration. The plugin records a comment on ordinary turn completion. Marking a ticket completed is explicit.

Tix removes a bound token after acknowledged completion. The launcher registers the worker's PID and start time and runs `tix credentials gc` on exit. Ordinary invocations also check periodically for expired tokens and orphaned Tix-provisioned worker keys. A newly provisioned key gets 24 hours to attach to a process. A live registered process or unexpired bound lease keeps a worker key available. Manually created profiles, cold roots and epoch keys stay outside this inventory. Local collection removes key material; the issuer can revoke outstanding server grants with the subagent revoke command.

## Revise instructions during a claim

A claim returns the effective ticket revision, lease generation and pinned specification context. While executing the ticket, its holder can edit it with the current lease. A writer on the recorded delegation chain can submit revised instructions while the holder keeps the lease.

```sh
tix revise TICKET --revision 1 --json edit.json
tix revision TICKET 2
tix ack TICKET --revision 2 --token-file /private/lease
tix complete TICKET --revision 2 --token-file /private/lease
```

The edit file supplies a title, a document, or both. The revision argument is the head you read. After a newer proposal supersedes it, refresh the diff before acknowledging. An active pending revision prevents completion. Its author can withdraw it with `tix withdraw TICKET --revision N`. The holder can use its existing turn binding to acknowledge or complete. For hook-driven completion after an edit, set `TIXOLOGY_TURN_REVISION` to the exact acknowledged revision.

A peer writer can use `tix comment TICKET 'Build image is available'`. Follow the informational stream with `tix comments TICKET --after SEQUENCE`. The agent-turn plugin checks for new comments between tools or model calls, and supplies a read command when it finds them. To replace a live holder, use `tix claim TICKET --force` with read, write and claim authority. Replacing an explicit assignee also requires reassignment authority. The prior owner loses its lease immediately.

Workers can discover credentials for their current task in the claim context. [Scoped secret delivery](scoped-secrets.md)
