<a name="agent-task-loop"></a>

# Agent tix loop

A supervisor grants a new agent access to a tix by its public key. Each agent keeps its own secret. A tix lease starts on claim, so creating and assigning a child tix does not run down its lease while the child is starting up.

## Phased coordinator approach

Assign one coordinator to each authorized phase. The coordinator owns delivery from intake through integration, including resolving blockers, recording decisions and arranging handoffs. Give each implementation tix a fresh agent conversation, scoped signer and worktree. The phase tix holds the evidence a replacement coordinator needs to resume.

| Role | Default placement | When to change it |
| --- | --- | --- |
| Coordinator | One per phase | Hand off ownership explicitly. Record the active claims and pending decisions before replacing the coordinator. |
| Implementer | One fresh session per claimed tix | Use a shared project pool by default. Bind each session to its tix and stop it after its handoff. |
| Suggestion approver | Shared across phases | Use a dedicated approver for a sensitive subtree or a busy queue. Give it approval access only at the destinations it reviews. |
| Code or phase reviewer | Shared independent reviewer | Use a phase specialist when domain knowledge matters. Preserve independent review of the implementer's exact revision. |
| Integrator | Shared per target branch | A phase integrator can prepare or stack changes. Coordinate merges to a shared branch and observe its authorization rules. |

**Start.** Enroll a linked coordinator worktree with `tix init --worktree --phase PHASE_ID`. Record its public identity, phase path, accepted prerequisites, worker limit, role assignments and review destinations on the phase tix. Designate a single dispatcher while the pilot uses an operator-managed worker limit. Have the approver verify its read and approve grants at each proposal destination and confirm its listener is running. If its dispatcher filters worker identities, register each new worker there. Route proposals to the designated independent approver even when the coordinator also holds approval grants. A role assignment describes responsibility. Its signer still needs the corresponding grants. A phase grant does not authorize edits to a project-wide specification.

**Dispatch.** Record the child IDs on the phase tix. Check each with `tix status TIX_ID` and read `tix ready` in the phase scope. Check dependencies, available slots and shared-file ownership. For the standard pool, the repository supervisor runs the plugin's `scripts/phased-worker.sh OPERATION IDENTITY_FILE` once per slot from the configured project. Give each slot a unique stable operation ID and private absolute pointer path. Each worker gets non-delegable read, claim and suggest on `/task/`, plus read and suggest on `/spec/`. Keep write, approval, and grant authority with separate roles. Before dispatch, list ready tix. Assign coordination and review work to their designated roles. Check that the independent approvers cover follow-up tix and specification proposals wherever workers can submit them. Verify that review and integration listeners cover the incoming work and that the dispatcher enforces phase capacity. Use a dedicated subtree signer when isolation is required. In the worker launcher select the slot's pointer with `TIXOLOGY_IDENTITY_FILE`. Keep the public signer key from the original provisioning receipt and pass it to the phased launcher with `--expected-signer`. Preserve each worker’s existing credential-store selection and signing context during upgrades. Use the normal claim-and-launch loop for a fresh session on each claim. Resume active claims with their original signer. The coordinator's conversation stays with the coordinator.

**Review and integration.** The implementer posts verification evidence and its PR. Suggestions go to the designated approver using the proposal ID. Code review goes to the designated reviewer with the commit SHA. Those are separate decisions. The integrator checks the reviewed revision and merge authorization, then records the resulting commit and outstanding rollout gates. Release the slot at the phase's agreed handoff and verify dependencies before starting another child.

**Resume.** Use `tix watch --branch /task/example-phase/` to wake the coordinator on phase status changes. On startup or reconnect, reconcile the ready list, known child statuses, pending proposals and open PRs. A status watch alone misses PR reviews and some proposal or comment activity. Resume existing live claims, preserve incomplete worktrees, and check a previous handoff before re-dispatching. Record amendments on the relevant tix so sibling workers receive them at intake. Stop the listener and retire temporary identities and completed worktrees when the phase closes.

For a first trial, observe two successive tix with one worker slot and shared approval, review and integration. Require distinct worker sessions, one active claim at a time, the intended tix and current intake at startup, and review evidence for the integrated head. Pause dispatch on a claim mismatch, lost lease, uncertain write or stale review. Record the discrepancy and resume after reconciliation. Against comparable completed tix from the previous dispatch setup, compare tokens per verified completed tix, repeated intake, claim-to-handoff time and time waiting for review. Record gaps in host-reported token usage. This is an operating procedure using the current CLI and plugin. Scheduling and role routing are the coordinator's responsibility.

## Assign a child

With the CLI configured for the lead agent and a project already bootstrapped, create a parent tix and hand off a direct child. Substitute a child Nostr public key in the second request.

```sh
tixology request POST /nodes --json - <<'JSON'
{"id":"parser","path":"/task/parser/","title":"Implement parser"}
JSON

tixology handoff - <<JSON
{
  "idempotency_key": "csv-assignment-1",
  "parent_id": "parser",
  "task": {"id":"csv","path":"/task/parser/csv/","title":"Parse CSV","priority":150},
  "assignee": "$CHILD_PUBKEY",
  "grants": [
    {"id":"csv-work","parent_id":"root-task","branch":"/task/parser/csv/","actions":["read","write","claim"]},
    {"id":"csv-context","parent_id":"root-spec","branch":"/spec/formats/csv/","actions":["read"]}
  ]
}
JSON
```

Tix creation, assignment, and all requested grants commit together. A retry can reuse the same idempotency key and request bytes with a fresh signature. Change the idempotency key for a different operation. The child can use its own grants as parents to assign work under `/task/parser/csv/` and pass on the relevant spec context.

Task priority is an integer from 0 to 255. The default priority for a new tix is 10. An upgrade preserves all stored priorities. A finding that inherits its parent priority keeps that value. A new imported tix gets the default. An import update preserves the stored priority. A proposal without a priority gets the default at approval. Set `priority` on task creation or on the nested task in a handoff. To reprioritize a tix, send a priority-only update with its current node version. This leaves any live lease and work revision in place. A pending work revision must be acknowledged or withdrawn first.

```sh
tix request PATCH /nodes/csv --json - <<'JSON'
{"expected_version":1,"priority":200}
JSON
```

Task reads, ready results, and readable claims include the priority. The priority is separate from any metadata inside the task document.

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

`claim-next` combines selection and checkout. The server first resumes the signer's oldest eligible live claim. For new work, the server checks eligibility before it selects a tix.

1. Tix with an assigned priority of 255 come first. A calculated priority cannot give a tix this position.
2. For each other tix, the server adds the assigned priorities of all distinct unfinished tix that depend on it. It follows direct and indirect unsatisfied `depends_on` edges through readable tix only. It counts each dependent once per candidate. The effective priority is the larger of this sum and the assigned priority.
3. The server selects the highest effective priority in the second group. It uses ascending canonical path for ties in each group.

For example, a tix blocks two tix with priorities 60 and 70. Both block the same tix with priority 100. The sum is 230. An independent tix at 240 comes first. An assigned priority of 255 also takes precedence over a sum of 1,200. A prerequisite of a 255 tix gets its numeric contribution only.

Use `tix ready --explain` to see `assigned_priority`, `effective_priority` and `downstream_count`. The calculation does not change the assigned priority. Each graph snapshot permits 10,000 visible open dependency edges and 200,000 edge visits. If a calculation exceeds a limit, the request returns HTTP 503. The server does not use a partial sum.

Dependencies, phase prerequisites, assignment, and branch permissions still govern eligibility. `ready` lists work in the same order. To continue after a page of 100, pass its last tix path to `ready --after`. The cursor uses the current rank of that tix. A change to a priority or a dependency between requests can move tix across the page boundary. Restart from the first page if you need the new order. For a path that is missing or outside the caller's queue scope, the server lists eligible results after that path in priority order. Renew before the deadline. Expiry and reassignment invalidate the token. A later claim returns a fresh one. Revoking a grant or key, or recovering the project roots, releases affected leases immediately when the owner loses claim access. Another live claim grant covering the tix keeps the lease active.

When editing a specification or appending history on behalf of a tix, include `task_id` and `lease_token` in the mutation. The server checks the tix lease and the permission on the destination branch in the same transaction.

An authorized parent can reassign a tix with `tixology reassign csv "$NEW_ASSIGNEE_PUBKEY"`. Reassignment cancels its lease and revokes every grant issued by that tix’s handoff, including spec and history grants and their descendants. Independent grants stay valid. Give the new assignee claim access before they claim the tix. Completion ends the lease and preserves the handoff grants.

## Suggest work after completion

Use `tix complete TICKET_ID --suggest-next` to complete an ordinary tix and
see work that became eligible when its last direct dependency finished.
The receipt lists up to five suggestions for the completing signer. Each
suggestion gives its ID, path, and priority in ordinary dispatch order. The
command starts no new lease.

The server checks current read and claim scope, signed policy, deferral,
phase and review gates, and capacity. It examines up to 128 matching
dependents and sets `suggestions_truncated` if its scan or result reaches
the limit with more entries. The scan filters by accessible branches before
applying the bound. Individual permission and readiness checks can exclude
the entire page. When truncated, use `tix ready` for a separate queue view.
Unrelated ready work and managed stages use
their own queues. A completion without `--suggest-next` has its usual
response.

For a signed API retry, send the same lease token, optional revision and
`"suggest_next": true` to `POST /tasks/TICKET_ID/complete`. The original
suggestions are saved with the completion. A retry applies current read
scope and adds no new suggestions. The first write consumes the signed
event. A matching receipt lookup is read-only and can be repeated while
the request remains valid. To retry from the CLI after local lease
retirement, supply the original token with `--token-file`.

## Defer a tix

Use `tix defer` to pause new claims for an open tix until a specified time.
Use `tix undefer` to end the pause early. Both commands require permission
to read and write the tix and a reason of up to 1,024 bytes.

```sh
tix defer csv --until 2027-01-15T10:00:00-08:00 --reason "Wait for the test data"
tix undefer csv --reason "The test data is available"
```

Supply an RFC 3339 timestamp with seconds and an explicit UTC offset. The
server uses its clock and removes the deferral at that second.
Dependencies, phase prerequisites, assignment, priority and permissions
still apply. A task with a live lease cannot be deferred. An active
deferral blocks direct claims, forced claims and managed dispatch.
It keeps the task open and preserves its `due_date`, ticket version,
work revision, and priority.

Use `tix status csv` to read an active deferral and its reason. Use
`tix list --status deferred` to find deferred tix. A task watch reports
the change to `deferred` and the status after the deferral ends. Read
the queue again after a wake to check all eligibility gates. A graph
check reports the active deferral as a temporary wait.

When scripts must recover a request, give the command the recorded
`--expected-sequence` and a stable `--operation-key`. Read the current
sequence with `tix request GET /tasks/csv/deferral`. Retry the same
command with the same key and values to read the original receipt.
Use a different key for a new change. If another edit changed the
sequence, read the current state before you submit a new change.

## Explain dispatch eligibility

Use `tix show TICKET_ID --json` to read the ticket record. The `read`
and `get` aliases accept the same option.

Use `tix status TICKET_ID` to read the task state and `dependency_blocked`.
An open task can have an unfinished task or phase prerequisite. In that
case, `status` stays `open` and `dependency_blocked` is `true`. The
field has no prerequisite IDs. If an older server omits the field, the
dependency state is unknown. Use the queue or the dispatch explanation
to check other requirements before a claim.

Use `tix ready --explain` to read the ready queue with its eligibility
details. Use `tix blocked` to read blockers for visible open tix. Use
`tix why TICKET_ID` to read a current explanation for one tix.

```sh
tix ready --explain
tix blocked
tix why csv
tix ready --stage review --phase release --explain
tix blocked --stage build --phase release
tix why csv --stage integration --phase release
```

Stage reads need both `--stage` and `--phase` on a server that provides
workflow dispatch. On a standard server use `tix phase status release`
for counts or `tix list --phase release --json` for the unfinished inventory.
Neither command establishes eligibility for a specific workflow role.

Each explanation gives the role, node version, effective work revision,
observed time, next action, and active lease deadline when available. The
`eligible` field describes a fresh acquisition. The `resumable` field
describes a live lease the caller can resume. Managed `ready --explain`
includes these leases in its `live` field. A deferred tix can also
have a policy blocker. When a deferral ends, read the explanation again
to see the remaining blockers. Managed explanations use the scoped
dispatch queue. An integration candidate can require a fresh provider
observation before acquisition.

The ordinary `blocked` result can return `next_cursor` even when the
page has no blocked tix. Use `tix blocked --after PATH` with that cursor.
A managed `blocked` result marks a bounded scan as `truncated`. Use
`--task TICKET_ID` or `tix why` to check a known tix in that stage.
Prerequisite information includes only task IDs the caller can read.
The service verifies authority and eligibility again when it acquires a
lease.

## Predetermined workflow

Use a predetermined workflow when the lead already knows the deliverables and their dependencies. Create the tix and add `depends_on` edges before starting the workers. A dependent tix becomes eligible after its prerequisites finish. A worker can read a project without being allowed to claim every tix in it.

An authorized lead can give a fresh identity one assigned tix. In this example the existing parent is `parser` at `/task/parser/`.

```sh
printf '%s\n' '{"id":"csv","path":"/task/parser/csv/","title":"Verify CSV quoting"}' |
  tix subagent new --operation assign-csv --parent parser --tix - --newkey \
    --nogrants --identity-out "$PWD/csv-worker.json"
TIXOLOGY_IDENTITY_FILE="$PWD/csv-worker.json" tix claim-next
```

An assigned child normally receives read on the project's tix, spec and history trees and write and claim on its tix subtree. The issuing identity needs delegable access for each of those rights. `--nogrants` makes every issued grant nondelegable. The identity file pins a keychain profile to its public key. If a launcher supplies both a profile and a pointer, they must agree. The operation name makes an interrupted provisioning request retryable with the same inputs. To revoke this issuer's provisioning grants for the worker, use `tix subagent revoke PUBLIC_KEY`. The authority chain determines which descendant grants lose effect.

## Dynamic worker pool

Use a dynamic pool when agents discover follow-up work as they go. The lead creates a parent tix, for example `parser`, and keeps it assigned to the lead. A proposer can have `read` and `suggest` on that subtree. A reviewer can have `read` and `approve`. A worker waiting to execute tix needs overlapping `read` and `claim`. The standard phased worker reads the project specification. If a phase needs historical evidence, the operator can also grant read on the relevant history branch.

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

Approval creates an unassigned tix. The lead can assign it with `tix reassign unicode PUBLIC_KEY`, or allow an eligible worker to claim it. To guarantee a particular assignee, keep competing workers outside that claim scope until assignment. Open `tix approvals` in a terminal to inspect and act on pending proposals interactively. Writers can also approve changes on their writable targets. The proposer and reviewer must use different identities.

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

`claim-next` and `next-task` first resume the same signer's authorized live claim in the project. A resumed tix carries a status-verification reminder. An empty queue returns JSON `null`; adding `--wait` keeps the process available over an authenticated WebSocket. Queue notifications trigger a fresh authorized claim or review query. Multiple workers racing for a tix can produce one successful claim.

Place project specs under `/spec/project/` or `/spec/repository/` and rules under `/spec/rules/`. Link tix and specifications with `references` edges. Context follows readable references, deduplicates cycles, and includes relevant recorded decisions. A worker can learn its effective permissions and inspect its tix's recorded turns via `tix request GET /tasks/TICKET_ID/turns`.

When readable links exist, the pinned context adds `external_references`.
Each item names its `origin_id` and `origin_revision`. The tix follows the
holder’s acknowledged revision. Specifications, rules and recorded decisions
use their first claim snapshots, filtered by current read access on every
page. External targets are never fetched.

Items follow the regular context groups in order of origin ID, relation,
target and reference ID. The ID hashes the origin and link fields except the
label with SHA-256. An occurrence suffix distinguishes duplicates in document
order. Removing a duplicate can renumber later occurrences. The list stops at
256 references or 256 KiB of serialized entries. If
`external_references_truncated` is true, inspect the readable origin documents
for additional links.

### End-of-turn updates and cleanup

Install the [agent turn plugin](../integrations/agent-turn/README.md) and start workers through its launcher. Use a fresh binding path with `tix claim-next --turn-binding FILE`; the file carries the project, tix and public claim reference. The lease token is saved in the OS keystore. For a long-running tix, `TIXOLOGY_TURN_BINDING=FILE tix heartbeat TICKET_ID --lease-seconds 900` renews the lease and its local expiration. The plugin records a comment on ordinary turn completion. Marking a tix completed is explicit.

Tix removes a bound token after acknowledged completion. The launcher registers the worker's PID and start time and runs `tix credentials gc` on exit. Ordinary invocations also check periodically for expired tokens and orphaned Tix-provisioned worker keys. A newly provisioned key gets 24 hours to attach to a process. A live registered process or unexpired bound lease keeps a worker key available. Manually created profiles, cold roots and epoch keys stay outside this inventory. Local collection removes key material; the issuer can revoke outstanding server grants with the subagent revoke command.

## Revise instructions during a claim

A claim returns the effective tix revision, lease generation and pinned specification context. While executing the tix, its holder can edit it with the current lease. A writer on the recorded delegation chain can submit revised instructions while the holder keeps the lease.

```sh
tix revise TICKET --revision 1 --json edit.json
tix revision TICKET 2
tix ack TICKET --revision 2 --token-file /private/lease
tix complete TICKET --revision 2 --token-file /private/lease
```

The edit file supplies a title, a document, or both. The revision argument is the head you read. After a newer proposal supersedes it, refresh the diff before acknowledging. An active pending revision prevents completion. Its author can withdraw it with `tix withdraw TICKET --revision N`. The holder can use its existing turn binding to acknowledge or complete. For hook-driven completion after an edit, set `TIXOLOGY_TURN_REVISION` to the exact acknowledged revision.

A peer writer can use `tix comment TICKET 'Build image is available'`. Follow the informational stream with `tix comments TICKET --after SEQUENCE`. The agent-turn plugin checks for new comments between tools or model calls, and supplies a read command when it finds them. To replace a live holder, use `tix claim TICKET --force` with read, write and claim authority. Replacing an explicit assignee also requires reassignment authority. The prior owner loses its lease immediately.

Workers can discover credentials for their current tix in the claim context. [Scoped secret delivery](scoped-secrets.md)

## Inspect phase status

Use `tix phase list` to match a registered ID to its canonical path.
The command emits JSON by default. Follow a nonempty `.next_after` with
`tix phase list --after ID`. Only register a new phase when you intend to
change the project. Registration needs both an ID and a non-root task path.

```sh
tix phase list | jq -r '.items[] | [.id, .path] | @tsv'
tix phase register release --path /task/release/
tix phase status release
```

If registration reports a conflict, inspect the existing ID and path
before retrying. Run `tix phase status PHASE` for a signed JSON snapshot. The report shows
ready, blocked and active counts for build, review and integration, with
phase-local slots where a schedule policy sets capacity. Readiness reflects
the caller's eligibility. Claims still recheck current authorization and capacity.
Bottlenecks and the suggested next action use fixed codes and include no
worker identifiers or task evidence.

A worker counts as verified when every active lease in this snapshot has recent
productive evidence for its exact holder, task and generation. For ordinary
claims, this is an accepted signed file-change batch or successful Git commit
receipt with a resulting head. The server must have recorded the evidence
within the active lease and the last five minutes. Managed leases without
equivalent live-generation work evidence count as unknown. Registration,
heartbeats and generic successful commands do not count as productive evidence.

A caller with only descendant read authority receives an incomplete snapshot
with unavailable counts. The report also withholds counts if examination
would exceed 128 open tasks or 128 live leases. An unclassified count identifies
open work the current host cannot assign to a supported dispatch stage.

The [signed phase status fixture](../qa/phase_status.py) exercises the report
with a disposable identity. Use the [phased coordinator preview build and
local Worker configuration](workflow/phased-coordinator.md#replay-locally)
to replay the managed review and integration checks. Run once per host.

```sh
PYTHONPATH=qa:crates/native/scripts python3 qa/phase_status.py \
  --native "$NATIVE" --cli "$TIX" --signer "$SIGNER"
PYTHONPATH=qa:crates/native/scripts python3 qa/phase_status.py \
  --worker-config "$WORKER" --cli "$TIX" --signer "$SIGNER"
```
