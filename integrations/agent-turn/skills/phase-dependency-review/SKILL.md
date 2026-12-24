---
name: phase-dependency-review
description: Initialize and start a build pool, launch a fresh worker or restart a slot. Use when reviewing phase dependencies, increasing concurrency, coordinating independent ontology review, or reviewing transient CLI recovery after phase execution.
---

Before accepting container work, use [devcontainer-setup](../devcontainer-setup/SKILL.md)
to check the commands against an empty credential store. Record required
logical references on each ticket and verify provider readiness.

## Review blockers and replace failed slots

The Tixology blocker supervisor checks the signed blocked queue every ten
minutes. With blocked work it wakes a read-only reviewer on a related status
or blocking graph change, or after the configured interval (default one
hour). Inspect `~/.local/state/tixology/blocker-review/journal.json` locally.
Verify suggestions against current signed status and acceptance criteria
before changing dependencies. Record evidence for stale edges and preserve
required reviews. A report cannot release a hold or authorize a deployment.

Workers are disposable. Retire and rebuild failed slots as needed without
asking again. Follow [worker replacement](../manage-agents/SKILL.md) to
preserve work, reconcile retained claims and revoke the retired signer.

## Start a build pool

Start in the enrolled operator checkout. Run `tix ready`. Check the assigned
role and reviewer. For ordinary project dispatch, use [shared builders](#enroll-phased-builders).
For a mixed queue with operator or recovery work, start one isolated worker
per authorized leaf tix. Use this block once per slot in a fresh Bash process.
Set `TASK` to the tix ID. Set `PLUGIN` to the absolute directory two levels
above this skill directory. To follow the latest activated Codex release in a
shell, set `PLUGIN="${CODEX_HOME:-$HOME/.codex}/tixology-releases/current/integrations/agent-turn"`.
Keep the link in the launcher path. Leave active hook registrations on their
verified release paths. Run `tix subagent new` from an operator shell outside
`tix session run`. The pool wrapper opens its own signing session.
It sets `PYTHONDONTWRITEBYTECODE=1` for the session command and its children
so Python imports leave the verified release unchanged.

Use a reviewed Git revision for `BASE` (default
`origin/main`). Install Git, jq, Python 3.11 or newer, tix and Codex first. Verify the
installed worker hooks in Codex. Do not run inside another signing session.

```bash
set -euo pipefail
umask 077
: "${TASK:?Set TASK}" "${PLUGIN:?Set PLUGIN}"
[[ $TASK =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ && $PLUGIN = /* ]]
[[ -f "$PLUGIN/scripts/agent-launch.py" ]]
[[ -z ${TIXOLOGY_SESSION_SOCKET+x} && -z ${TIXOLOGY_SESSION_CAPABILITY+x} ]]
[[ -z ${TIXOLOGY_IDENTITY_FILE+x} && -z ${TIXOLOGY_PROFILE+x} && -z ${TIXOLOGY_TURN_BINDING+x} ]]
base=$(git rev-parse --verify "${BASE:-origin/main}^{commit}")
slot="$HOME/.local/state/tixology/build-pool/$TASK"
branch="build/$TASK"
if [[ ${POOL_MODE:-fresh} = shared ]]; then
  : "${OPERATION:?Set a unique slot operation}" "${PROJECT_HOST:?Set the signed project host}"
  [[ $OPERATION =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]*$ && $PROJECT_HOST =~ ^[A-Za-z0-9.-]+$ ]]
  slot="$HOME/.local/state/tixology/build-pool/shared-$OPERATION"
  branch="build/shared-$OPERATION"
fi
case ${POOL_MODE:-fresh} in
  fresh|shared)
    if git show-ref --verify --quiet "refs/heads/$branch"; then exit 1; fi
    mkdir -p "$(dirname "$slot")"
    mkdir "$slot"
    mkdir "$slot/loop"
    tix comment "$TASK" "Worktree $slot/work, branch $branch at $base. Coordinator owns cleanup."
    git worktree add -b "$branch" "$slot/work" "$base"
    if [[ ${POOL_MODE:-fresh} = shared ]]; then
      "$PLUGIN/scripts/phased-worker.sh" "$OPERATION" "$slot/identity.json" > "$slot/receipt.json"
      export TIXOLOGY_IDENTITY_FILE="$slot/identity.json"
      cd "$slot/work"
    else
      cd "$slot/work"
      tix init --worktree --task "$TASK"
      tix credentials workspace > "$slot/enrollment.json"
    fi
    ;;
  retry-preflight)
    cd "$slot/work"
    [[ $(git branch --show-current) = "$branch" && $(git rev-parse HEAD) = "$base" ]]
    [[ -d "$slot/loop" && ! -L "$slot/loop" ]]
    contents=$(find "$slot/loop" -mindepth 1 -maxdepth 1 ! -name .pool-admission.lock ! -name .pool-supervisor.lock -print)
    changes=$(git status --porcelain)
    [[ -z $contents && -z $changes ]]
    ;;
  *) exit 2 ;;
esac
if [[ ${POOL_MODE:-fresh} = shared ]]; then
  key=$(jq -er '.identity.public_key | select(test("^[0-9a-f]{64}$"))' "$slot/receipt.json")
  domain=$PROJECT_HOST
  [[ $(tix pubkey) = "$key" ]]
  tix ready | jq -e 'length > 0' >/dev/null
else
  key=$(jq -er '.public_key | select(test("^[0-9a-f]{64}$"))' "$slot/enrollment.json")
  [[ $(tix pubkey) = "$key" ]]
  tix ready | jq -e --arg id "$TASK" 'map(.id) == [$id]' >/dev/null
  domain=$(jq -er '.origin | capture("^https://(?<host>[A-Za-z0-9.-]+)(:[0-9]+)?/?$").host' "$slot/enrollment.json")
fi
python3 -B "$PLUGIN/scripts/pool_rollout.py" run-session "$slot/loop" -- bash -eu -c '
  socket=$(printf %s "$TIXOLOGY_SESSION_SOCKET" | jq -Rs .)
  lock_options=()
  if [[ $(uname -s) == Darwin ]]; then
    inventory_lock=$(python3 -B "$1/scripts/codex_inventory_lock.py")
    lock_options=(-c "permissions.builder.filesystem={ $inventory_lock = \"write\" }")
  fi
  python3 -B "$1/scripts/agent-launch.py" --loop "$2/loop" \
    --expected-signer "$3" --max-tickets 1 -- codex exec -m gpt-6.2-sol \
    "${lock_options[@]}" --enable network_proxy -c "default_permissions=\"builder\"" \
    -c "permissions.builder.extends=\":workspace\"" \
    -c "permissions.builder.network.enabled=true" \
    -c "permissions.builder.network.mode=\"full\"" \
    -c "permissions.builder.network.enable_socks5=false" \
    -c "permissions.builder.network.dangerously_allow_all_unix_sockets=false" \
    -c "permissions.builder.network.unix_sockets={ $socket = \"allow\" }" \
    -c "permissions.builder.network.domains={ \"$4\" = \"allow\" }" \
    -c "shell_environment_policy.inherit=\"all\"" \
    -c "shell_environment_policy.include_only=[\"PATH\",\"HOME\",\"LANG\",\"TMPDIR\",\"TIXOLOGY_*\",\"XDG_STATE_HOME\",\"XDG_CONFIG_HOME\"]" \
    "Verify the assignment and latest comment. Build and test only this tix. Do not merge or deploy. Submit the exact tested commit and evidence for independent review. For negotiated detached review use the installed hook prepare-review-handoff and finish the turn after preparation. Otherwise retain the lease pending signed acceptance. Only after verified acceptance and integration use prepare-completion. Report a blocker and stop on repeated failure."
' worker "$PLUGIN" "$slot" "$key" "$domain"
```

The signing session permits the worker socket and the HTTPS project host.
On macOS the worker also needs write access to the existing session inventory
lock for synchronization. Select it inside the signing session. If validation
fails, verify the enrollment and state directory before retrying. Keep the
inventory JSON and credentials directory outside the writable set.
The launcher checks the signer and host before a claim.
In a second operator terminal run `tix status "$TASK"` and
`tix actions list "$TASK"`. Match the claimant to the saved key. Verify a
recent test result or a worktree change for this generation. A wait, PID
or heartbeat alone does not prove progress. Stop on repeated failures.

If the first preflight failed before a claim, check the signed status.
Confirm that the supervisor exited and the loop contains at most the two pool lock files.
Set `POOL_MODE=retry-preflight` and repeat the full block with the same
`PLUGIN`, `TASK` and `BASE`. Keep the original enrollment.

For a retained claim, stop. Do not use fresh setup or preflight retry.
Check the original supervisor, signer, generation, worktree and handoff
with the coordinator. Keep the original loop for recovery.
After signed closeout and integration,
check for live users and changes. Remove the worktree with `git worktree remove`.
Retire the worker and remove unused slot files after evidence review.

Use [record-findings](../record-findings/SKILL.md) to record learnings, bugs, issues, problems, and new work from the phase in native Tix. Read the capture reply for likely duplicates before dispatching a follow-up.

Use [tix-knowledge](../tix-knowledge/SKILL.md) when earlier work or a decision can resolve an open dependency question. Verify the cited evidence.

Before opening new phase tasks or designing replacements, check existing modules and capabilities with compact searches:

```sh
tix code search "role_standby" --limit 5
tix search "supervisor" --path /spec/repository/ --limit 5
```

## Choose a queue read

For a question about tix, show unfinished work by default. Run `tix list --json`.
Include blocked, deferred, claimed, held and review work. Exclude completed and
resolved tix. Follow each nonempty next cursor with `--cursor` and the same filters
when the question needs all pages. Report any limits on read access.

For new tix in a named batch, keep the request inside that batch. For example,
use `tix list --phase delivery --json` for the delivery phase. For a named branch,
use `tix list --path /task/delivery/ --json`. If the batch specifies exact IDs,
use only those IDs. For an explicit status request, run `tix status ID` once
for each named ID. It returns JSON. Do not replace a batch with all open tix.

Use `tix ready` only for dispatch. An empty result can omit unfinished work.
A queue question gives no permission to claim work. Avoid a forest export or
a status sweep for routine questions. Include closed history only for an
explicit history request, an audit or troubleshooting. For a completion audit,
use `tix list --completed-only --json`.

## Check one dependency

An open tix can still have blockers. For one known tix, check direct
blocking task prerequisites with a bounded read:

```sh
tix graph dependencies --task demo-17 --depth 1 --limit 25 --json |
  jq '{visibility, truncated, blockers: [.rows[] | select(.kind == "depends_on" and .blocking)], next_cursor}'
```

With `scoped` visibility, hidden blockers may exist even if the list is empty.
Continue with the same filters and `--cursor` until `next_cursor` is null.
If `truncated` is true, report the result as incomplete even after the last page. Use
`tix phase status PHASE --json | jq '.stages.build.ready'` for the phase
build count. If visibility is incomplete, report the gap. Use the
dispatch queue to select a specific eligible tix.

Set task dependencies before claim. Use `tix graph suggest` for one
ordinary open, unassigned, unleased tix outside managed workflows and
registered phases. The server returns HTTP 409 for dependency edits on
a claimed tix. Keep the claim intact and report the conflict to the
coordinator. Phase-level prerequisites use the phase approval workflow.
They lock after member review. A claim alone does not impose that lock.
A phase with leased or completed members can add only an integrated
prerequisite.

Use `tix graph check` to check the visible graph. A conditional result needs
evidence for its waits. If the result is unknown, identify the missing evidence.
For a cycle, find the incorrect prerequisite. Preview the proposed change with
`tix graph check --proposed plan.json` before an authorized repair. Exit code 5 means
the graph has an infeasible milestone. Read the report. The preview changes
no edges. Repeat the check after the repair. Preserve valid alternative routes.
If more findings are needed, pass the returned `next_findings_offset`
as `--findings-offset` and `findings_revision` as `--expected-revision`.
Keep the same proposed change and scope. On HTTP 409, restart the report
without paging flags.

If the installed CLI lacks a command, check its help and the installed version.
Upgrade with the standard verified stable installer. Preserve the workspace
binding and any intentional pin. Until the upgrade, use a scoped read of a
known tix or report the missing capability. Never widen scope to bypass an
error. For a signing failure, check `tix session check` in the assigned shell.
For an uncertain write, check the signed receipt before any retry.

## Review phase dependencies

Run this review when a coordinator requests high parallelism, before increasing a phase worker limit, or when a handoff changes an assumption other workers rely on.

1. Read the current phase plan, acceptance decisions, active claims and the queue in the coordinator's authorized scope. Use `tix ready` for ready candidates, `tix read ID` for context and `tix status ID` for known queued or active tix. The ready list omits blocked and leased work. Inspect the readable graph for those dependencies. Mark incomplete visibility.
2. For each proposed pair of concurrent tix, identify what each consumes and produces. Check shared migrations, schemas, API contracts, generated artifacts, test infrastructure, deployment order and integration ownership. Cite a tix, file or decision for each suspected dependency. Shared paths alone do not prove an ordering requirement.
3. Distinguish hard prerequisites from coordination risks. Prefer integration of the producer as the release milestone. Use review approval only where an authorized decision explicitly permits consuming that exact reviewed revision. Invalidate that assumption if the revision changes.
4. Return the independent tix, each proposed dependency with direction and release milestone, any unresolved question and a justified worker count. Include current claims when counting slots. A concurrency cap alone cannot express ordering.
5. Submit proposed graph or scope changes through the project's authorized workflow. Leave scoped work awaiting acceptance. Re-read state before dispatch. If a proposed hard edge would form a cycle, surface the conflict to the coordinator before dispatching the affected work.

Only for an authorized graph audit that needs evidence outside the scoped reads, export the readable graph with `printf '%s' '{"mode":"forest","history_limit":0}' | tix export jsonld -`. Check integration against the merge commit on the target branch. Record unverifiable milestones as unknown. When a producer revision changes after review or a proposed edge is rejected, repeat the affected portion of the review.

While a hard prerequisite is awaiting acceptance, coordinate a pause of generic claimers for the affected queue. Dispatch confirmed independent tix by ID with `tix claim ID`. This is a coordinator convention until the server enforces phase gates. Send supported tix and specification proposals with `tix suggest` for independent approval. Record unsupported changes with the authorized coordinator.

## Check pending follow-ups before approval

The `duplicates` field ranks readable unfinished tix. Pending proposals appear in the scoped approvals queue.

1. Use `tix approvals show PROPOSAL_ID` to verify the follow-up and its `change.parent_id`. Check the ranked tix that can change the review decision.
2. Before approving the follow-up, use `tix approvals list` to find other pending `follow_up` proposals with the same parent. Use `tix approvals list --after CURSOR` when another page can contain a related proposal.
3. Compare the proposed change and evidence for each relevant sibling. If two proposals cover the same work, coordinate which one to approve. If a required scope is unreadable, ask the designated reviewer to check that scope before approval.

## Read a pinned workflow

Use `tix workflow status TASK` from the enrolled worktree to read the task’s pinned digest, current state, and `steps` with their role, evidence, and availability. An unavailable step or a missing-adapter message is a reason to give the coordinator the status and transition before taking another action.

The reviewed predetermined-tree and suggestion-pool sources in `crates/workflow/packages` provide examples for authors. Give a changed contract a new version and run `tix workflow validate FILE` on the local Turtle source. Record the returned digest with the review evidence. Validation uses the local file. Project admission and authority require their own signed operations.

## Enroll phased builders

Use the [startup block](#start-a-build-pool) with `POOL_MODE=shared` only
after the checks below. Set `TASK` to the coordination tix for the
worktree record. This mode can claim **any eligible project tix**.
Use fresh task mode if the queue includes restricted work. Set
`PROJECT_HOST` to the project HTTPS hostname without a scheme or port.
Set `OPERATION` to a different stable ID for each approved slot.
Run one foreground process per slot. Start with one. Each process stops
after one assignment. On interrupted provisioning, use the original
operation and pointer to reconcile the receipt. Do not create a second
identity or run task mode on the shared slot.

Use a shared project pool by default for ordinary build tix. From the configured repository operator checkout, run the installed plugin's `scripts/phased-worker.sh OPERATION IDENTITY_FILE` for each slot. Use a unique stable operation per slot and a separate absolute pointer path in private state. Retry the same operation and path after an interrupted setup. The worker gets read, claim and suggest on the project's task tree and read and suggest on its specification tree. The five grants are non-delegable. Select the pointer with `TIXOLOGY_IDENTITY_FILE` in the slot launcher and run the signed preflight. Use a fresh host session per claimed tix. Keep existing claims on their current signer until closeout.

Run `tix ready` before dispatch. Assign coordination-only tix and review tix to their designated roles. Check independent approval coverage for follow-up tix under `/task/` and ontology proposals under `/spec/`. Verify reviewer and integrator coverage and phase capacity before allowing project-wide claims. Use a narrower signer when a phase requires isolation. Preserve the exact-tix enrollment required by managed workflow previews. Keep approval, write and delegation authority with their designated roles.

## Release a builder to its next tix

At intake, check the signed handoff capability for this ordinary supervised claim. In a session that supports `detached-review-v1`, submit the exact Git head and verification evidence with `python3 "$TIXOLOGY_TURN_HOOK" review-ready HEAD EVIDENCE`. To pause work for an external prerequisite, use `prepare-hold-handoff NEXT_OWNER REASON` with the designated coordinator's public key. Finish the turn cleanly. The loop drains local updates and verifies the signed release receipt before it claims new work. The waiting tix stays visible to the next role. A crash before release retains the claim. Restart the original slot with the same signer and private state directory after an interrupted acknowledgement.

Check the role state on the service when following up on a submitted tix. A reviewer can request changes and return it to builders. The designated operator can resume a held tix when the prerequisite is met. Keep using the retained-claim review procedure on older services and on claims already using that protocol.

## Review ontology proposals throughout a phase

Start a separate reviewer before dispatch. Give each worker `read` and `suggest` on the affected specification scope. Give the reviewer a different signer with `read` and `approve` there and read access to tix and evidence context. Choose a reviewer independent of the worker and the worker's delegates, with no authorship of the proposed change. Use the designated scoped reviewer even if a coordinator's write grant also permits approval. Use the narrowest scope and keep the reviewer's signer separate from workers' claim identities. If a worktree enrollment only grants spec read access, have an authorized delegator provision the additional rights explicitly.

### Worker

1. When a contract, prerequisite, or design decision changes, read the **complete** live source graph and its version together. Use the project's designated specification binding. In this repository that is destination `/spec/repository/`, source `specification`. A signed `POST /exports/turtle` with `mode: import`, destination and source returns Turtle and the `Tixology-Graph-Version` response header on native SQLite and Workers. The CLI's `tix export turtle -` prints the Turtle body only. The `context.project_ontologies` entry in a claim response can supply a paired `turtle` and `version`. For a live claim, its holder can also read `tix request GET /tasks/TICKET_ID/context` and follow `next_cursor` as needed. Claim context may be pinned to an older revision. Refresh live state before using it and let the server check the version on submission. Exports can omit triples that reference unreadable local terms. If completeness or the version cannot be established, ask the scoped coordinator for a verified baseline.
2. Prepare the full replacement Turtle, preserving unrelated assertions, `rdfs:seeAlso` cross-links, and stable IRIs. Keep `rdfs:comment` concise and link exact `tx:implementedBy` and `tx:verifiedBy` repository paths. Include affected capabilities and predecessors, observable behavior, and evidence anchored to the tix, plan, exact commit or PR head, test command and result as applicable. Mark decisions under design or awaiting integration as planned. Use shipped status only with verification and integration evidence. Record the intended semantic diff and the evidence where the reviewer can find it, such as on the phase tix. The expanded single-stage publication budget allows up to 20,480 statements, 5 MiB of wire N-Triples, and 128 parts; if the graph approaches that limit, shard topic modules under separate `specification-<topic>` sources instead of stripping cross-links.
3. With the scoped worker signer selected, set `graph_version` to the observed version and use the complete proposed graph in `candidate.ttl`. This example targets the repository specification.

   ```sh
   jq -cn --argjson version "$graph_version" --rawfile content candidate.ttl \
     '{kind:"ontology_edit",edits:[{
       destination:"/spec/repository/",source:"specification",
       expected_version:$version,content:$content
     }]}' > proposal.json
   wc -c < proposal.json
   tix suggest proposal.json
   ```

   The signed JSON body must fit in 65,536 bytes, including escaping. Each RDF edit also allows up to 2,048 parsed triples, 256 KiB of expanded terms, 256 blank nodes and 256 distinct local references. These bounds apply on both hosts. A proposal supports up to 16 distinct specification bindings and also caps the combined review baseline at 256 KiB and the scope set at 128 KiB. Candidate compaction only reduces the submitted body. The repository specification can already exceed the body limit as checked-in Turtle, before adding a change. Its exported Turtle may be larger still. If needed, compact it with an RDF-aware serializer and check graph isomorphism with the original candidate before submission. If a limit blocks the proposal, record it and continue with independent PR review. The authorized publisher must confirm that the reviewed full graph fits the publication limits before syncing it. A partial graph would remove existing assertions. Use version zero only for a new binding.
4. Record the proposal ID and evidence with the tix and continue independent work. If submission has an uncertain outcome, ask the reviewer to check the queue for the intended change before resending. If the proposal conflicts or settles as stale, obtain the new complete graph and version, reapply the intended change, verify the new diff, and submit a fresh proposal for review. Check `tix approvals show PROPOSAL_ID` for the actual outcome. Address a rejection using the reason recorded on the phase tix. For an ineligible proposal, ask the coordinator to resolve the current grant or mutation constraint before resubmitting.

### Independent reviewer

- Run `tix approvals list --wait` under the reviewer identity. It returns one page and exits. Inspect each item in scope with `tix approvals show PROPOSAL_ID` and use `tix approvals list --after CURSOR` with the returned `next` value until the queue pass is complete. Start each new pass from the head. Resume waiting once the queue drains. If an item is deferred for evidence, record and escalate it, then use periodic non-waiting lists until it is resolved. A pending item makes `--wait` return immediately. Continue paging so deferred items cannot hide later proposals.
- Recheck current project and grants on restart. The client's WebSocket notifications only wake the query. After reconnect or restart, list the authorized queue afresh and check settled outcomes before retrying an uncertain decision. Run waits under a supervisor-imposed deadline because the client can retry transport errors indefinitely. After a deadline, check the queue without `--wait` before starting another watch. Escalate repeated failed checks and use bounded retry after an error. Stop and report a watch closed with code 4003 as ended authority. Native SQLite allows 64 simultaneous watchers per project. Use a scoped supervised poll of `tix approvals list` if the host cannot sustain the WebSocket.
- Compare the proposal's stored `before` and replacement graphs semantically, including any assertions filtered from your own export. Reject removals outside the intended diff. Verify the stated diff, base version, scope, evidence and planned or shipped status against current tix and repository state. Approve only after an independent review with `tix approve PROPOSAL_ID`. Use `tix reject PROPOSAL_ID` for a proposal that fails review and record the reason on the phase tix for the worker. Inspect the actual outcome, including `stale` and `ineligible`, with `tix approvals show PROPOSAL_ID` or the scoped audit at `GET /history/proposals/outcomes`. A replacement proposal needs its own review. Queue arrival alone never authorizes approval.
- Reconcile repository changes with the current PR head and the reviewed specification and history files. A new head requires checking the affected evidence again. If an approved live assertion now cites outdated evidence or overstates what landed, have a worker propose a versioned correction for independent review and hold any dependent release decision for revalidation. After an authorized merge, verify the exact merge commit, reconcile the live graph with that reviewed source and capture the export comparison. For this repository the Turtle files govern publication, and an authorized publisher appends reviewed history snapshots to a new `history-<short-merge-sha>` source, subject to the import and RDF limits. Use a semantic RDF comparison because serialization can differ. If live and Git differ, record the divergence and bring it to the authorized publisher with the reviewed revision and explicit replacement policy. An approved live proposal does not merge a PR.

## Preserve each worker’s signer

Keep each worker’s credential configuration with its own enrollment when installing, expanding, or upgrading a pool. A template can supply reviewed plugin code. Preserve the destination worker’s identity pointer, signing broker, credential-store selection (including an unset `XDG_STATE_HOME`), and private archive. Provision a fresh signer for a new worker. Copying another worker’s runtime configuration, keychain, session socket, capability, or Codex authentication file can silently select that worker’s credentials.

Read the public key from the original provisioning receipt (`jq -er '.identity.public_key' "$receipt"`) independently of the configuration being installed. Pass it as `--expected-signer "$public_key"` before `--` in that worker’s `agent-launch.py` invocation, including on restart. Pointer-based worker loops require this argument. Keep the original public enrollment receipt when upgrading an existing launcher. Verify the live signer and a signed read from the destination before and after an upgrade. On mismatch keep the previous enrollment and stop before claiming work.

### Coordinator

- Before launching a phase, record its start time in Unix milliseconds and generate a fresh run ID with `python3 -c 'import secrets; print(secrets.token_hex(16))'`. Export it as `TIXOLOGY_RECOVERY_RUN_ID` for the coordinator and pass it through to workers that run `tix`. Keep the same ID when resuming the phase.
- Give agents clear phase boundaries, file ownership and integration milestones. Check active claims and competing edits before dispatch and after boundary changes. Resolve conflicting files or source bindings before dispatching overlapping work. Record dependency pauses, blocked proposals, expired claims and repair actions on the phase tix.
- Monitor reviewer liveness and queue age during the phase. Register a managed reviewer's long-lived host with `tix credentials attach --pid REVIEWER_PID` under its scoped identity when started outside a launcher that registers it. Relaunch a disconnected reviewer with its approved scoped identity or provision another independent signer. If an unattended host cannot access the scoped signing socket, use an authorized session that preserves the reviewer's signer and role. Escalate if that is unavailable. Do not substitute a proposer or broad operator identity for review.
- Before closing the phase, verify pending decisions or explicitly hand them off, reconcile completed claims and repository evidence, stop standby sessions and clean up temporary worktrees and private artifacts after delivery. Let leases expire or use authorized reassignment where appropriate. Keep proposer grants live through pending decisions. Revoke temporary grants after completion or an explicit handoff, and close their signing sessions. Run credential collection outside the session where applicable.

#### Review recovery after execution

After the workers finish, run this from the phase checkout with the same
origin and project:

```sh
tix trace recovery-report --run-id "$TIXOLOGY_RECOVERY_RUN_ID"
tix trace recovery-report --local --run-id "$TIXOLOGY_RECOVERY_RUN_ID"
```

The second report covers startup failures before the CLI selected a project. For a bound worker, run the installed `scripts/turn-update.py recovery-status` with its binding to check outbox lock contention, recovery and exhaustion counts. These are lower bounds when the outbox database is busy.

If workers could not inherit the run ID, run
`tix trace recovery-report --since-ms "$phase_started_ms"` and account for
overlapping activity in the checkout and project. Review `issues` for
unresolved episodes and groups where `repeated_recovered` is true. Use
`events` to check invocation IDs, attempts, outcomes, and time spent.
Check the final tix or queue state for unresolved mutations before retrying.
Record recurring or unresolved issues and known coverage gaps in the phase
handoff, using the classified labels and counts. This review is available
when opt-in trace collection is disabled.

On a host with the role dispatch preview, use the [standby supervisor](../../README.md#standby-roles).
Keep its operator plan and retained claim data outside the worktree.
Use a separate signer and worktree for each role.
Read the signed queue again after reconnect.
Record a repair action when the role cannot advance.
In manual recovery, use `--recover-only`.
Never restart generic claiming during recovery.
On a host without the preview, use the separate proposal reviewer procedure above.

## Observe active builds and keep a phase ledger

Start the observer from a private state directory outside Git. Select the approved
signer's profile, project and origin explicitly in the signing session environment.
Read-only sampling outside Git preserves the workers' bounded checkout trace
stores. Use the observer with the scoped reviewer and, where needed, a worker
who can see their own known proposal IDs. A successful empty approval list can
also mean the signer lacks review rights. The observer reports the signer so the
coordinator can check coverage.

Keep a local roster with worker names, tix and their actual supervisor PIDs.
Record each PID's birth identity while the process is running.

```sh
observer=/absolute/path/to/agent-turn/scripts/build-observer.py
python3 "$observer" --process-start "$worker_pid"
python3 "$observer" roster.json --ledger phase-activity.json --since "$phase_start"
python3 "$observer" roster.json --ledger phase-activity.json --interval 30
```

The phase start is Unix seconds. Use one writer and one ledger per phase and
project. The ledger survives restarts and the observer rereads the roster every
sample. A roster can contain the following fields.

```json
{
  "workers": [{
    "name": "build-worker",
    "pid": 12345,
    "started": "501 Sun Dec 6 03:30:00 2026",
    "ticket": "build-ticket",
    "had_claim": true,
    "worktree": "/absolute/path/to/worktree",
    "expected_head": "0123456789abcdef0123456789abcdef01234567",
    "pr": "https://github.com/owner/repo/pull/42",
    "debug": "/absolute/path/to/debug.jsonl"
  }],
  "proposal_ids": ["known-proposal-id"],
  "comment_tickets": ["phase-ticket"],
  "verified_creations": [{
    "id": "build-ticket",
    "recorded_at": 1796527514,
    "evidence_id": "coordinator-create-record"
  }]
}
```

Copy the actual `--process-start` output into `started`. The observer requires
only `name`, `pid` and `started` in each worker entry. Use a standby loop's PID
to monitor the loop and the current host's PID to monitor the turn. Set
`had_claim` after observing that claim. A missing or replaced process next to
a claimed tix warrants checking the actual lease with the coordinator.
A tix can be reassigned independently of local process state. An open tix
after a confirmed claim warrants checking expiry or reassignment. A worktree
head change or a new PR head warrants checking whether the current review
covers the new revision. The PR probe records the current head, PR-wide
review decision, and approval commit hashes from up to 100 latest approval or
change-request reviews through `gh`. Later informational reviews leave approval
evidence visible.
A PR-wide decision alone does not identify a review of the current head. The
observer reports missing review head evidence and leaves decisions to the
coordinator.

Record proposal IDs immediately from successful signed submissions and add them
to the roster. The pending queue excludes the caller's own proposals. For every
sample the observer pages the visible queue from the head and looks up known
IDs that did not appear in that queue. The ledger records observed pending
states separately from submissions and settled outcomes. It retains IDs,
timestamps, public signer keys and resulting tix or graph versions. A
proposal that settles between polls contributes its submission and outcome.
The pending observation count can be lower. Never treat the absence of a
proposal in a partial page scan as a decision. A malformed entry is counted
separately and the observer continues to later items and pages. A settled outcome may be visible
by exact ID even when the history scan failed. If a page exceeds the signing
transport's response capacity, use scoped exact-ID reads and record the gap.
Do not retry a mutation on the basis of a failed page.

Keep tix creation, unique claims, completions and informational comments
separate from proposal counts. The observer counts approved follow-up
creations and accepted handoff trace events, and deduplicates claims and completions by claim ID, with a tix revision
fallback for completions. Signed comment pages for tracked
tix are consumed by sequence. Direct creation or state changes without a
matching trace or approval receipt can fall outside observer coverage. Add
direct tix creations to `verified_creations` only after the coordinator verifies
the creation, using its timestamp and stable evidence identifier. Report
remaining coverage gaps. Resumes, polls and hook notes do not increment lifecycle counts.

The observer uses a five-second deadline per CLI, PR or local probe and reads
five pages per queue by default. History is sorted by proposal submission time.
An older proposal settled after the phase started can fall beyond the page
limit, so keep exact IDs for any proposals carried into the phase. A change
during pagination can appear on the next pass. It reads the newest 256 KiB of each configured debug log and ignores
partial lines at the window boundary. Start with a baseline, keep the interval
shorter than the log window under load, and check `coverage` on every report.
Protect raw debug logs because CLI parser diagnostics can include argument
values. Share only the observer's aggregated output and sanitized evidence.
Before calling the build settled, sample after the independent reviewer posts
its decision and verify the exact proposal and resulting tix or graph
version. Preserve the original acceptance criteria when adding observed
evidence. Record the reviewed commit and test result in a signed comment if
a proposal would otherwise replace requirements. After an approval attempt,
check the actual settled outcome and resulting revision, then read it back.
Record an apply failure independently from a rejection or stale decision.

## Restart pool workers

Managed build-pool and native-pool loops drain automatically on update.
For operator maintenance run the following from outside the worker.

```sh
python3 "$PLUGIN/scripts/pool_rollout.py" drain "$slot/loop"
```

Start build and native slots outside a signing session with the
`pool_rollout.py run-session` wrapper shown above. It can reopen the same
signer session once if the server confirms the first attempt had no
assignment. Keep the same enrolled signer, target and worktree available
to the wrapper and its child processes.

Pass the pool root to drain every slot. Only use `immediate` for an emergency.
It stops the worker process group and can leave an interrupted claim.
Keep all evidence and reconcile signed status with the original signer before
resuming. See [pool updates](../../README.md#pool-updates) for recovery.
