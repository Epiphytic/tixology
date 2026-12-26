# Tixology agent turn plugin

Use the plugin to connect an agent session to its tix. A managed worker claims a tix, reads the current project information it can access, and starts a new agent session. See [Claim and launch](#claim-and-launch).

At the end of a turn, the plugin records a comment on the tix. It works with Codex, Claude Code, and Google Antigravity. The tix stays in its current state after a regular turn. Codex and Claude Code include `agent-turn:worktree-setup`, `agent-turn:phase-dependency-review` and the explicit [`agent-turn:code-search`](#opt-in-code-search) skill.

Use [`agent-turn:manage-agents`](skills/manage-agents/SKILL.md) to inspect a listener, manage a local service or recover a signed command after disconnect.

Use [`agent-turn:access-recovery`](skills/access-recovery/SKILL.md) when a
worker must enroll or needs a specific permission. Keep the original
worker signer. Request only the rights necessary for the assignment.
Use the private handoff and check the live rights before you retry the
blocked operation.

Use [`agent-turn:record-findings`](skills/record-findings/SKILL.md) during authorized Tixology work.
Record lessons, bugs, issues and workarounds on the related tix.
Check existing work and pending proposals before you propose new work.
A turn update does not create a follow-up tix.
Verify the saved record and include its ID and state in the handoff.

Use [`agent-turn:tix-knowledge`](skills/tix-knowledge/SKILL.md) when an open question needs project history or reusable evidence.
Choose one narrow query and stop when its evidence answers the question.
Use the same skill to record a scoped fact with a finite lifetime.

The hook sends the turn ID and a short comment through `tix turn-update --stdin`. These are the only fields in the signed tix update. If you enable the local trace, it can also record text from the user. Antigravity uses local transcript data to identify separate turns that have the same prompt.

## Managed secret delivery

For a protected macOS Codex assignment, start the worker signing session
before passing `--secret-controller-fd` to the launcher. The supervisor
must connect the private descriptor to an independently authorized manager.
See [managed Codex consumers](../../docs/scoped-secrets.md#managed-codex-consumers)
for the policy file, supported hosts and a setup example. Tasks without
secret references need no controller.

## Phased build pool

From the configured operator checkout, run `"$plugin/scripts/phased-worker.sh" OPERATION IDENTITY_FILE` once per slot. Use one unique operation and absolute pointer path per worker. Pass the pointer with `TIXOLOGY_IDENTITY_FILE` and the original receipt’s public key with `agent-launch.py --expected-signer "$public_key"`. The worker can claim across the project and propose changes to tix and specifications. Independent reviewers approve proposed changes. [Phase setup and dispatch](skills/phase-dependency-review/SKILL.md#enroll-phased-builders)

## Standby roles

Use the [dependency review procedure](skills/phase-dependency-review/SKILL.md) before parallel dispatch.
Use a host that supports the phase schedule and role dispatch preview.
Give each role a separate enrolled worktree and signer.
Limit the proposal reviewer to the specification scopes that it can review.
Use a different signer for each proposal author.
Do not copy client configuration between roles.

Make a private directory outside the checkout.
Set its permissions to 0700.
Put the operator plan in this directory.
Use the public keys from the enrollment receipts.
Each row starts a separate signing session.
The following example uses placeholder keys.

```json
{
  "phase": "release",
  "age_seconds": 300,
  "roles": [
    {"stage":"build", "workspace":"/work/build", "signer":"BUILDER_PUBLIC_KEY"},
    {"stage":"review", "workspace":"/work/review", "signer":"REVIEWER_PUBLIC_KEY"},
    {"stage":"integration", "workspace":"/work/integration", "signer":"INTEGRATOR_PUBLIC_KEY"},
    {"stage":"proposal", "workspace":"/work/proposals", "signer":"APPROVER_PUBLIC_KEY"}
  ]
}
```

Start the supervisor in the foreground.

```sh
python3 "$plugin/scripts/role_standby.py" "$private/plan.json"
```

The supervisor starts a separate Claude session for each assignment.
It checks the active signer before it reads the queue.
The proposal listener lists the backlog again after each wake or disconnect.
A notification does not authorize a decision.
Check the semantic change, scope and current version before review.
Use the JSON lines on standard output to identify idle roles, the backlog, aging work and stalled listeners.
Each build, review, or integration listener registers for 90 seconds before a queue check.
Registration does not reserve a slot.
The server limits new role leases to 300 seconds.
If integration requires a provider observation, supply the verified JSON file in the private directory.
Use the file name `TASK.REVISION.provider.json`.
The server checks the evidence when it processes the claim.
The listener skips tasks that have no required observation file.
An `exited_with_artifact` record requires a signed submit receipt for the claimed revision.
The coordinator must still dispatch the artifact.
A `missing_decision` record retains the proposal ID for another signed check.
Check the proposal with `tix approvals show ID` before any manual action.
Keep the private directory when you restart the supervisor.
Use `--once` for one pass.
Use `--recover-only` to check retained claims without requesting new work.
Do not remove a retained claim until you verify the server state.
Stop the supervisor with SIGTERM.
Retire the scoped grants after the last verified handoff.

### Run a pool with multiple builders

Add one independently enrolled build row per available worker. Run the parent
from the project administrator's enrolled checkout. It opens a single
operator signing session or verifies and reuses an inherited one. macOS
can request approval at a terminal. Unattended starts fail if approval is
needed. Each role opens its own session in its own enrolled worktree.
The parent reads the phase schedule and records scaling decisions. Its
signing session and profile stay out of the child environments. A failed
initial decision delays startup with bounded backoff. A single pass exits
unsuccessfully in that case. Recovery-only mode never starts new work.

The roster sets the available workers. The [phase policy](../../docs/workflow/phase-schedule.md)
sets the maximum number of simultaneous claims. For example, put
`"scaling": {"window": 1800, "ttl": 300, "budget": 5}` in the plan to
allow up to five builders with a 30-minute observation window and five
minutes of evidence freshness. Choose a window appropriate to the role
lease and the workload. Listeners can stay connected at zero demand.
Only the claim transaction authorizes an assignment.

The parent checks claim and milestone changes and reassesses at least every
30 seconds while available. It hashes declared files in the assigned
workspace against a baseline for each live assignment. It skips unsafe
paths, links and observations over 64 files or 16 MiB. Only digests go
to Tix. For long tests, the trusted test or build harness can atomically
replace `SIGNER.milestone` beside the plan with one ASCII line containing
`TASK START KIND SHA256`. Use the task ID and start second from the signed
schedule's `scaling.active_scopes`, one of `test`, `log`, or `resolved`,
and the lowercase digest of a new result, advancing build milestone or
resolved review finding. Never emit a timer tick or a new attempt ID as
evidence. Replaying a digest cannot refresh the observation. Keep this
directory private and remove stale receipts after the assignment ends.

## Recover a supervisor Stop checkpoint

On a dedicated, clean worker checkout, add `--resume-stop-once` to the usual
`agent-launch.py --loop PRIVATE_STATE_DIRECTORY -- HOST ...` command. Use the
same private state directory, enrolled signer and worktree when restarting
the supervisor. Use a fresh host command. Ordinary loops use `claim-next --wait`.
[Managed pools](#pool-updates) poll for work. Both wait without running a model.

Before a restartable Stop, commit the work on the assigned branch and send
checkpoint notes to `python3 "$TIXOLOGY_TURN_HOOK" prepare-checkpoint` on stdin.
Use this JSON shape. Keep each string within 512 UTF-8 bytes and use empty
strings for unavailable optional evidence. Keep signing material out of notes.

```json
{
  "accepted_work": "Added the eligibility check and committed the regression test",
  "remaining_objectives": "Verify the branch on the target host",
  "tests": "python3 -B qa/test_stop_supervisor.py",
  "evidence": "Exact test or review receipt reference",
  "blockers": "",
  "ontology": "",
  "next_action": "Review the committed change and repeat its focused checks"
}
```

The Stop hook freezes the descendant commit and changed tree, branch, worktree
identity, signed work revision, notes and one-restart budget. Its signed turn
comment includes the checkpoint digest. The supervisor checks the exact comment
receipt, live generation, signer, current revision and role where the assignment
carries role authority. It checks the stopped host identity and the clean checkout
before reserving one fresh launch. Checkpoint notes remain prior worker observations.
The next host follows the current signed assignment and receives a fresh session.
Later tickets have a new intake bundle and their own budget.

An interrupted delivery with no signed receipt holds the claim. A missing Stop,
empty commit, rewritten or dirty worktree, explicit cancellation, replaced
generation, pending release intent, or spent budget also holds the claim. Preserve
the checkout and private state while reconciling with the same signer. A crash
after the reservation holds the claim even when no second host actually started.
Once Tixology has closed or released that exact generation, rerun the same
supervisor command with `--reconcile-stop` in place of `--resume-stop-once`.
This reads back the signed settlement, archives retained evidence and exits.
After a proven closeout or handoff following recovery, the supervisor keeps a
`resumed-*` or `completed-*` state directory with the decision for inspection.
Review its signed closeout and live users before removing it. Native in-session
compaction and reset acknowledgment are handled separately from this restart path.

### Native host recovery check

Use an ephemeral Codex `exec` or a fresh Claude Code print session with the
plugin hooks enabled. Claude Code's `--bare` option disables its opening hooks
and is rejected for managed launches. A Codex bootstrap session receives the
checkpoint pointer through its SessionStart context. Claude Code receives it
in the scoped appended prompt file.

Run the native trials from a checkout with the corresponding CLI installed.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B qa/native_host_lifecycle.py codex
PYTHONDONTWRITEBYTECODE=1 python3 -B qa/native_host_lifecycle.py claude
```

The trials target Codex 0.177.1 and Claude Code 2.1.332. They create private
homes, enable the working-tree plugin, and use scripted loopback providers.
A local service double supplies claim, Stop, handoff, and review receipts.
Each trial admits at most 12 provider requests of 128 KiB each.
An ordinary session with an inherited binding overlaps the build. The trial
compares actual provider requests and checks that the ordinary session makes
zero Tix calls. It interrupts the verified build process after a fixture Stop
receipt, probes compaction of the dead session, checks the persisted B1 restart
reservation, and reviews the exact Git commit from a fresh checkout.
These noninteractive modes recover by starting a new process when the old
session cannot acknowledge compaction.

### OpenCode and Antigravity

OpenCode 2.4.6 supports a managed connection to a password-protected V2 server
on `127.0.0.1`. Start `opencode serve` in the assigned worktree with
`OPENCODE_PASSWORD` set, and set `TIXOLOGY_OPENCODE_URL` to the assigned local
server URL. Pass `opencode --managed-http "Initial prompt" --follow-up "Next prompt"`
as the host under `agent-launch.py`. Use a dedicated server for the worktree.
The adapter checks the live signed assignment and opens a fresh native session.
It sends no signer credentials to the local server. A follow-up requires the
exact accepted Stop followed by the matching completed native compaction
and an empty inbox. On SIGINT, SIGHUP, or SIGTERM the adapter interrupts the
exact native session and waits for it to become idle. If it cannot verify
that exit, code 78 holds the assignment before another host can launch.
A failed compaction holds that conversation. A supervisor with an
accepted B1 checkpoint may start a fresh session when policy permits it.
Use `--require-compaction` with `--loop` and an explicit OpenCode follow-up
when the assignment requires an acknowledged native reset.

Antigravity 1.5.29 reports whether a Stop callback belongs to a continuation.
A managed Stop requires a root conversation, initial execution, an idle hook,
and a normal terminal reason. With `--resume-stop-once`, the launcher also
waits for the clean host exit before delivering the tentative Stop. A later
continuation holds that Stop and leaves the retained evidence available.
The Antigravity maintenance command for stored conversations does not
acknowledge a live in-session reset. Required live compaction holds before
the supervisor claims work.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B qa/native_other_host_lifecycle.py opencode
PYTHONDONTWRITEBYTECODE=1 python3 -B qa/native_other_host_lifecycle.py agy
```

Both trials use private client homes and synthetic loopback providers.
The OpenCode trial also checks a native compaction failure, a fresh
fallback session, and the real launcher using a local Tix CLI fixture.

## Install

Use a POSIX host with Python 3. Install a Tixology CLI that supports `claim-next --turn-binding`, `heartbeat`, `turn-update`, `credentials`, and `session run`. Sign in to the agent host. Use an authenticated Tixology keychain profile.

Set `tix_repo` to the absolute path of a Tixology checkout that you control. Keep the launch settings under your control. Run the commands for your agent host.

```sh
plugin="$tix_repo/integrations/agent-turn"

# Codex
codex plugin marketplace add "$tix_repo"
codex plugin add agent-turn@tixology

# Claude Code loads the plugin at launch.
claude --plugin-dir "$plugin"

# Antigravity CLI
agy plugin install "$plugin"
```

- **Codex.** Use `/hooks` to review the commands before you trust them. The [hook manifest](hooks/hooks.json) lists SessionStart, UserPromptSubmit, SubagentStart, PostToolUse, and Stop. Review each change before you trust a new hook definition.
- **Claude Code.** Start the host with `--plugin-dir` to load the hooks.
- **Antigravity.** The installer reads the plugin's root hook configuration and installs the `tixology-turn` hook.

See the hook instructions for [Codex](https://developers.openai.com/docs/hooks), [Claude Code](https://code.claude.com/docs/en/hooks), or [Antigravity](https://antigravity.google/docs/hooks).

Review phase dependencies before you start many agents or increase the number of workers in a phase. In Codex, select `agent-turn:phase-dependency-review`. In Claude Code, use `/agent-turn:phase-dependency-review`. See the [phase dependency review skill](skills/phase-dependency-review/SKILL.md).

## Activate hooks for an assigned host

Installed hooks need an activation receipt from the Tixology launcher. A
plain host launch gets empty hook output even if its environment includes old
binding or intake selectors. A new assigned launch needs a CLI whose
`claim-next --turn-binding` records the origin, project, ticket, claim,
generation and signer. It also needs a service that supports signed
`GET /tasks/ID/context/linked` and `tix status ID`. A legacy CLI binding
with only the project, ticket and claim cannot activate these hooks.

The launcher binds the activation to its host process, workspace, intake
revision and first session. Do not use `/clear` or another in-host reset
during an assignment. Start a new assigned launch after a lease change or
reset. Use only the launcher's exact session resume when you intend to
continue an existing conversation. Keep a prior plugin installation
available until its live sessions have exited.

The first validated opening emits an attempt ID in the hook diagnostic
stream. The same ID identifies opt-in trace records and the corresponding
local Stop outbox record. A Stop with a valid local receipt is queued during
a signing or service outage. The hook checks the signed assignment before
sending a Stop or replaying it. Check the outbox status and retry with the
original binding. A retired generation cannot send again. When the service
exposes an exact signed receipt, the retry can acknowledge a turn that
already landed without sending it again.

The standby role supervisor verifies its separate role lease before it
launches Claude. Those sessions use signed role commands for their handoff.
They have no activation for the ordinary turn outbox.

## Update or recover the Codex plugin

Let active turns finish before you update the plugin. Close each Codex session that uses the plugin. This applies to marketplace updates and updates with `setup.sh --codex-plugin`. Codex can remove the previous plugin directory during an update. A turn that still uses that directory can report `No such file or directory (os error 2)` when it runs a hook.

For a native pool worker that is still assigned, stage a reviewed release
under a separate alias in its existing Codex home. Activate or restore the
worker selection at a signed clean handoff. Keep the original and candidate
packages available while any host or retained handoff uses them.
[Native pool cutover](../../deploy/native-pool/plugin-cutover.md)

If a hook reports a missing file after an update, check the result of the interrupted turn before you repeat its work. For a claimed tix, read its signed status and turn updates first.

1. Close each Codex session that uses the plugin.
2. For a local marketplace, check that the checkout has the intended revision. If the installed files are missing, run `codex plugin remove agent-turn@tixology`. Run `codex plugin add agent-turn@tixology` to install the selected plugin. With an attested release checkout, you can use the [combined installer](../../README.md#install-and-initialize-the-cli).
3. Start a new Codex session in the worker directory. Open `/hooks`. Review each new or changed hook. Trust it there if you approve.
4. Run `bash setup.sh --check-codex-hooks` in the worker directory. The check reads the current installed hooks. Start a new session for the next turn.

## Give a scoped role its next Tix commands

For a pinned task, use `tix workflow status TASK` for the authorized next step and its required evidence. See the [workflow qualification guide](../../docs/workflow/w2a-qualification.md) for package authoring, validation and replay.

When launching a reviewer, approval reviewer, coordinator, integrator, or
ontology reviewer, include the command card in the agent's prompt. Generate
it from identifiers already verified by that role's signed Tix session. The
card contains read commands only and works with the role's existing scope.

```sh
python3 "$plugin/scripts/role_guidance.py" reviewer --task "$task"
python3 "$plugin/scripts/role_guidance.py" approver --proposal "$proposal"
python3 "$plugin/scripts/role_guidance.py" coordinator --task "$phase_task"
python3 "$plugin/scripts/role_guidance.py" integrator --task "$task"
python3 "$plugin/scripts/role_guidance.py" ontology --proposal "$proposal" --ontology "$destination" "$source"
```

Pass `--review-turn` with the exact turn ID from signed
ordinary review readiness to read that specific review receipt. If an independent agent runs without signing authority,
supply the relevant signed command results in the prompt and have it report
missing evidence. `review-apply.py inspect` includes the card for the
proposal it verified.

## Supervise ontology review

Keep a separate scoped reviewer session running while workers propose versioned
ontology changes with `tix suggest`. The reviewer drains the pending pages,
checks the complete graph diff and evidence, and waits again with
`tix approvals list --wait`. The coordinator monitors that session and links
live review outcomes to the repository's reviewed source and PR. The plugin
provides the skill instructions. The coordinator starts and supervises the
session separately from the plugin's tix worker loop.
[Reviewer and coordinator procedure](skills/phase-dependency-review/SKILL.md#review-ontology-proposals-throughout-a-phase),
[tix loop](../../docs/task-loop.md#continuous-ontology-review).

Run `scripts/build-observer.py` from a private state directory with the scoped
signing session to sample worker, tix, proposal and GitHub review status.
Its optional phase ledger keeps deduplicated activity and coverage across
restarts. [Observer setup](skills/phase-dependency-review/SKILL.md#observe-active-builds-and-keep-a-phase-ledger).

<a name="recover-a-ticket-edit-approval"></a>

## Recover an approval for a tix edit

Run `scripts/review-apply.py` inside the separate scoped reviewer's signing
session. Use an absolute private state directory outside Git. Read the exact
proposal with `tix approvals show ID` and review its target, base version,
previous fields and proposed changes. `inspect` reports a digest of that
proposal ID, proposer, submission time, change and baseline. After independent
approval, record the exact digest and attempt to apply it.

```sh
python3 /absolute/plugin/scripts/review-apply.py --state-dir /private/review inspect "$proposal_id"
python3 /absolute/plugin/scripts/review-apply.py --state-dir /private/review apply "$proposal_id" --reviewed-digest "$digest"
python3 /absolute/plugin/scripts/review-apply.py --state-dir /private/review resume "$proposal_id" --wait-seconds 30
```

The receipt records the decision and base version separately from each
retained-work HTTP 409, the pending outcome and the final signed readback.
Recovery allows one additional apply attempt, within the same reviewer,
project and origin, after signed tix completion at the reviewed node version.
An expired lease can leave retained work on an open tix. The optional wait
uses intervals of one, two, four and up to eight seconds. Each signed probe has
a five-second timeout. Later invocations can resume the saved receipt.

A changed target version or replacement proposal needs fresh review. After an
uncertain mutation, resume checks the exact proposal outcome without sending a
second write. A settled approval records the service's reviewer and resulting
version and checks the requested fields at that version. The receipt preserves
a verified readback if the tix changes later. Preserve the
receipt when handing off an unresolved apply, and keep the proposer and
reviewer grants available through the decision. The build observer remains
read-only and can track these same proposal IDs.

## Prepare a candidate after the target branch changes

Run the ontology merge preview from the repository checkout. Use Git 2.38 or
later and the built `tix` CLI (`tix ontology merge-preview`, implemented in
`crates/ontology-ops`). Supply the full commit ID of the current target branch
and the full commit ID of the reviewed head.

```sh
tix ontology merge-preview "$base" "$reviewed_head"
```

The preview uses a temporary Git index for a history root conflict. It reads
each root and its imports from the exact Git tree. It compares the complete
graphs with the expected result of the three-way merge. Two new history
records can add separate values to the history inclusion list. A conflict
in a module file requires manual review.
The preview returns `rework_required` if branches change the same predicate
to different values or if the command cannot verify the result. The JSON
response identifies the graph and predicate (or `operation`/`path`/`target`)
when they are known. When a Turtle file contains multiple defects (for example,
a blank node or an invalid import before a later syntax error), the streaming
Rust `oxttl` parser can report a different real defect first than the retired
two-pass Python `rdflib` parser. On timeout or I/O failures,
`tix ontology merge-preview` emits `git_operation_failed` or an I/O error
reason, and any nonzero `git hash-object` exit during history-conflict repair
(including a timeout kill, status `-1`, because that branch does not check
`timed_out`) emits `git_hash_object_failed`, rather than the retired script's
generic `cannot_verify_exact_tree`.

For `review_required`, prepare a replacement candidate from the reported tree.
Compare the candidate commit's tree ID with the reported tree ID. Run the
repository ontology test on that commit. Use the signed workflow to return
the replacement to ontology and Claude review. Obtain new integration
authorization for the exact reviewed candidate. Check the target commit,
pull request metadata and active lease generation before integration.
If any of these values change, stop and ask for a new review.

Run `uv run --offline --with rdflib==7.4.0 python3 -B qa/test_ontology_merge_preview.py`
(with `TIXOLOGY_TEST_TIX_BIN` pointing at the built `tix` binary if not under
`CARGO_TARGET_DIR` or `crates/cli/target/`) to test the preview on local Git
commits. The test imports `rdflib` to verify the merged Turtle graphs.

## Preserve each worker’s signer

Keep each worker’s credential configuration with its own enrollment when installing, expanding, or upgrading a pool. A template can supply reviewed plugin code. Preserve the destination worker’s identity pointer, signing broker, credential-store selection (including an unset `XDG_STATE_HOME`), and private archive. Provision a fresh signer for a new worker. Copying another worker’s runtime configuration, keychain, session socket, capability, or Codex authentication file can silently select that worker’s credentials.

Read the public key from the original provisioning receipt (`jq -er '.identity.public_key' "$receipt"`) independently of the configuration being installed. Pass it as `--expected-signer "$public_key"` before `--` in that worker’s `agent-launch.py` invocation, including on restart. Pointer-based worker loops require this argument. Keep the original public enrollment receipt when upgrading an existing launcher. Verify the live signer and a signed read from the destination before and after an upgrade. On mismatch keep the previous enrollment and stop before claiming work.

## Configure a worktree

In Codex, select `agent-turn:worktree-setup` from the installed plugin's skills. In Claude Code, use `/agent-turn:worktree-setup`. The skill guides the same CLI workflow described in the [CLI reference](../../crates/cli/README.md#git-worktrees). For an existing Codex installation, follow the [plugin update procedure](#update-or-recover-the-codex-plugin).

Plugin installation never enrolls a worktree. An operator can bind a worktree with `tix init --worktree --task TICKET_ID` before launching the agent. Use `--phase PHASE_ID` for a phase and reserve `--full` for an explicit full-access choice.

## Claim and launch

Choose a fresh filename in a private persistent directory outside the checkout for the claim binding. From an enrolled checkout, use its bound identity with both `TIXOLOGY_PROFILE` and `TIXOLOGY_IDENTITY_FILE` unset. The launcher pins the enrolled workspace for the session, and hooks use `tix credentials workspace` to check its identity. A standalone worker profile can be used outside an enrolled repository. Inside an enrolled repository, a worker profile inherited from the environment must match the binding or be a managed identity for the same target. The claim binds the hook to one project, tix, and lease incarnation. The file holds a non-secret claim reference. Keep it with its outbox until all updates have been delivered or inspected. Use a new binding filename for a new lease incarnation.

```sh
umask 077
mkdir -p "$HOME/.local/state/tixology/agent-turns"
turn_dir=$(mktemp -d "$HOME/.local/state/tixology/agent-turns/claim.XXXXXXXX")
(unset TIXOLOGY_TURN_BINDING; tix claim-next --lease-seconds 900 --turn-binding "$turn_dir/binding.json") &&
    test -f "$turn_dir/binding.json" &&
    export TIXOLOGY_TURN_BINDING="$turn_dir/binding.json"
```

Check the returned tix and its current status before beginning work. A no-work response has no binding to launch. With the binding set, `tix claim-next --wait` reads that exact live claim and its authorized context without returning the lease token. If the binding is stale, the command fails and leaves the queue untouched. The direct CLI response puts the first current ontology page in `intake` and its base route in `intake_route`. Follow `intake.next_cursor` with a signed `tix request GET` on the route until it is null. Treat `context.rules` as the pinned rules for the effective revision. If the current view exceeds the traversal bounds, `intake.error` identifies the failure and the existing lease and pinned context remain available.

In the agent workspace, run the matching command with the exported profile and binding.

```sh
python3 "$plugin/scripts/agent-launch.py" -- codex
python3 "$plugin/scripts/agent-launch.py" -- claude --plugin-dir "$plugin"
python3 "$plugin/scripts/agent-launch.py" -- agy
```

For an explicitly selected standalone profile, set `TIXOLOGY_PROFILE=my-agent` before claiming and launching. For a provisioned identity pointer, unset `TIXOLOGY_PROFILE` and explicitly export
`TIXOLOGY_IDENTITY_FILE=/absolute/private/worker-identity.json` before claiming and launching. The CLI verifies the pointer's pinned public key.

The launcher opens a [Nostr signing session](../../crates/cli/README.md#unattended-nostr-signing-sessions) before starting the host or verifies a session it inherits. Start the launcher while you can approve any OS credential-store prompt. If approval or key loading fails, the host never starts. The same session supports the host and its hooks. In a supervised loop it also signs claims and status checks across successive host processes. The launcher registers the host PID before it runs. OS credential collection is deferred during the signing session. Run `tix credentials gc` outside the session for immediate collection, including after a crash. For a dedicated executable, set `TIXOLOGY_TURN_BINARY` to the absolute path of a trusted `tix` binary. Otherwise the launcher resolves `tix` from its trusted `PATH` at startup. It pins that executable for the host and hooks. The hook stays idle when `TIXOLOGY_TURN_BINDING` is unset.

### Keep a bound worker lease alive

Launch the actual Codex, Claude Code or Antigravity executable through
`agent-launch.py`. The launcher signs `tix heartbeat` for the original claim
after the attached process starts, then every 60 seconds while it is alive.
Each renewal requests a 900-second lease and has a five-second command budget.
A quiet host continues to renew. A changed binding, a rejected renewal or
process exit stops further requests. A transient failure can be retried
within the last confirmed lease window. An in-flight request gets its
remaining budget to settle, and the launcher records the outcome. The launcher supplies the private binding to the signer and does not
pass a raw lease token to the host.

The private `binding.json.exit.json` receipt records the original binding,
the observed host exit status, and the last confirmed renewal time. If the
launcher was killed before it recorded an exit, the receipt can still show
`running`. Check the process and signed `tix status TICKET_ID` before relying
on that record. An ordinary host exit calls for review. Completion still
requires an explicit verified update and signed status. A supervised loop
can also confirm a direct `tix complete` after a clean host exit. It reads
the signed completion of the effective work revision under the original
claim generation and signer. If an informational Stop update was rejected after that completion,
the supervisor keeps it and the exit receipt in a private `completed-*`
directory before starting the next tix. Failed state transitions and unclear
completion keep the binding available for review.

To recover an unfinished tix after the signing session ends, verify the
original tix status and use the same scoped signer to obtain a new binding.
Run `(unset TIXOLOGY_TURN_BINDING; tix claim-next --turn-binding NEW_PRIVATE_PATH)`.
If the lease remains live, the service can resume it for the same signer.
Verify the returned tix and claim, then export the new binding before
launching a conversation. Preserve the original receipt for review.

### Record host runs

A claim-bound Codex or Claude Code launch in Git queues a fresh run and its
start in a private SQLite outbox under
`${XDG_STATE_HOME:-$HOME/.local/state}/tixology/action-outbox`. The signer sends
the public worktree ID to identify the checkout. The ID follows a moved
linked worktree, and historical events persist when Git removes the checkout.
The database holds up to 16 MiB per worktree and retains unsent evidence for
up to seven days. At capacity it reclaims completed runs whose records have
all been accepted and tracks missed launches under their original claim.

The launcher sends evidence in the background and gives pending writes a
bounded flush before the completion hook releases its claim. The signed
timeline is available with `tix actions list TICKET_ID`. Run
`python3 "$plugin/scripts/activity.py"` to inspect local delivery states,
last observation times and coverage gaps. Pass the public worktree ID to read
a removed checkout's retained outbox. A missing exit
leaves the server timeline at its last observation. An exit first observed
after the claim ends remains in the local outbox with its delivery status
and original claim generation.

### Record Git activity

Bound Codex and Claude Code launches prepend a private Git shim to the host's
`PATH`. The shim runs the selected Git executable with its original arguments,
streams and hook configuration. It records the operation, outcome, elapsed
milliseconds and, when the checkout can be verified, the observed ref and HEAD
after the command exits. The outbox omits command arguments, commit messages,
author identities, remote URLs and absolute paths. An unavailable collector
leaves Git usable.

One observer samples each worktree HEAD and one observer samples shared heads,
tags and notes per repository within the same local state directory. Shared
ref events have repository scope. Overlapping enrolled runs produce a
coverage gap in place of shared ref names. When runs share a worktree, its
HEAD observations also pause. A run starting or exiting during a sample
invalidates the affected baseline. A worktree observer can retain changes in the
symbolic branch target even when its object ID stays the same. Git object
author and committer dates are separate from the time the observer saw the
change. The collector excludes remote-tracking refs and names containing
`@`. It signs through the existing action outbox.

The observer waits 500 ms between samples and checks up to 4,096 shared refs.
It records up to 128 changes per sample and reports a coverage gap at either
limit. Above the shared-ref limit it retries shared enumeration every five
seconds while continuing to sample worktree HEAD. A sample has up to one
second to look up timestamps after comparing
refs. Outbox batches contain up to 128 events and use a conservative 48 KiB
budget inside the service's 64 KiB envelope limit. The existing 16 MiB local
outbox and seven-day retention apply.

When an unreachable checkout returns or the run ends, the observer records
the interval since it first lost access. After SQLite write contention, it
records the missed interval when writes resume. If storage stays unavailable,
it cannot persist evidence for that interval.

External Git invocations can leave ref snapshots when a change persists until
the next sample. Reads, changes reversed between samples and intermediate
states inside one sampling interval can be invisible. Absolute executable
paths, Git libraries and shells that replace `PATH` bypass command capture.
The command's resulting ref and HEAD come from a post-exit observation.
The snapshot scope describes where Git state was observed. Its actor and
causal command are unknown.

Run `python3 qa/git_activity.py` for real Git fixtures and
`python3 qa/git_activity.py --profile` to measure 100 plain and 100 enrolled
status commands, sample sizes from one ref through the configured limit and
overflow, and observer CPU at the overflow limit. The signed action HTTP
suite in `python3 qa/run.py` submits real collector envelopes to native
SQLite and local workerd and verifies exact replay receipts.

### Record file activity

Bound Codex and Claude Code launches watch the enrolled worktree using
inotify on Linux and FSEvents on macOS. The launcher reports its effective
interval at startup. The default is 10 seconds. A repository value set with
`git config --local tixology.fileBatchSeconds 5` takes precedence over the user
value set with `git config --global tixology.fileBatchSeconds 5`. Values must
be whole seconds from 1 through 300. An invalid effective setting disables
file collection for that launch and records unavailable coverage.

The collector records repository-relative path operations through the
existing run outbox. It applies Git ignore rules and excludes credential
paths, Git metadata, nested checkouts, collector state, build directories and
symlink targets. It preserves the spelling of eligible paths and redacts
rename endpoints independently. File events describe observed worktree
activity, and the signer identifies the reporter. A window retains up to
512 observations and 256 KiB of serialized observations. The collector
rechecks path exclusions up to four times when a window fills. Each file
event carries up to 128
changes and approximately 32 KiB of change data. An empty window produces
no file event.

Before hook-driven completion and at launcher exit, a bounded filesystem
fence cuts the pending window even when the timer has time left. The outbox
keeps each cut on its original run and claim generation. Paths observed
during overlapping launches on one worktree are represented by an
unattributed coverage gap. Overflow, an incomplete native fence, unpaired
rename observations and restart after an unobserved exit can leave gaps.
If a running watcher exits unexpectedly, the launcher retries after five
seconds and records the unobserved interval when collection resumes.
FSEvents can report an updated path alongside a coverage gap when a rename's
direction is unknown. On Linux, inotify registers up to 512 worktree
directories through their open descriptors, acquires child directories
without following symlinks, and invalidates moved directory watches.
New directories can change before registration. The collector reports
a coverage gap for that interval. The directory limit excludes common
build and private directories. If the watcher cannot register a directory
or loses its root watch, it reports incomplete coverage for each subsequent
window until the watcher restarts.

Run `python3 qa/file_activity.py` for the batching and handoff fixtures.
Set `TIXOLOGY_FILE_TEST_BINARY` to the absolute path of the built `tix`
binary to include the native watcher fixture. Run
`python3 qa/file_activity.py --profile /absolute/path/to/tix` for idle,
50-file and 2,000-file measurements with a local outbox.

### Load current ontology at intake

Deploy a service with the signed `GET /tasks/ID/intake` route before refreshing
and using this plugin against that service. Older services return an error and
leave the claim available for recovery.

The supervisor requests linked project intake when the local CLI supports
`tix claim-next --linked-intake`. The CLI checks the signed host capability
before claiming and remembers the negotiated format in the private binding.
A compatible CLI can use the existing paginated intake to prepare a
launch. The assigned hooks still require generation-bound credentials and
the signed linked-context read for revision validation.

Linked intake starts with one indexed neighborhood page scoped to the live
claim. The assignment and acknowledged rules remain pinned to the work
revision. The initial query reads current authorized source revisions from
the project specification and linked repository modules. It tries a readable
acknowledged reference first, otherwise the first indexed readable root.
The default query follows reference edges outward for one hop. To continue,
send the returned `selection` with the opaque `neighborhood.cursor` to the
signed intake route. Further pages keep the same source revisions while
rechecking the lease and read grants. A cursor expires at its original
deadline even after a heartbeat. A new query uses the latest authorized
revisions. The supervisor provides the first page and continuation command
in the private startup snapshot. An oversized first page is available on
demand from its query. When the linked view is temporarily unavailable,
the claim and pinned assignment are still available.

The negotiated live view uses the index without exporting entire source
bindings. First-assignment archival initialization retains the legacy
snapshot for older readers. A generic Codex worker starts with
`tix claim-next --wait`, which reads the current assignment for a supervised
binding. A worker starting manually without a binding uses the same command
to wait in its enrolled worktree. Other bound Codex and Antigravity launches use their regular
startup hooks. Claude Code receives the data via its appended prompt file.
The private data at `TIXOLOGY_CLAIM_CONTEXT` excludes lease tokens,
secret catalogs and historical copies of the project ontology. The launcher
rejects a payload above 192 KiB before starting the host. If the startup hook
is unavailable, the launcher reports the failure and the Stop hook leaves the
tix untouched. If the graph or scope changes
during paging, restart the launcher with the same live binding to reload
context from the service.

## Opt in to local execution traces

Use the instrumented CLI and enable collection from the repository whose runs
you intend to study. The setting applies to that Git checkout and its linked
worktrees for the selected Tixology project. A worker can launch with the
enrolled worktree identity or the explicit `TIXOLOGY_IDENTITY_FILE` pointer.
Use a live claim binding and launch the host executable as shown above so
the launcher can join its run to the tix. Set `TIXOLOGY_TRACE_PHASE` to a
phase identifier if the run is part of a tracked phase.

```sh
tix trace enable
tix trace inspect
tix trace report
tix trace export
tix trace export --include-private > /path/to/private/tixology-evidence.json
tix trace disable
tix trace purge
```

The default export contains aggregates. The explicit private export can
include submitted user text and should go to a user-owned private directory
outside Git. Set a restrictive `umask` before exporting. The collector uses
private local state outside Git and applies the retention limits reported
by `inspect`. `disable` stops new collection and preserves existing data.
`purge` deletes retained collector evidence for the selected checkout and
project. Exported files are under your control and are retained separately.
A launcher or hook collector error reports a dropped observation and leaves
ordinary tix delivery usable. The report includes known dropped and evicted
event counts. These are lower bounds when an unavailable disk or collector
cannot persist a loss. A null counter means its value was unavailable. The
CLI checks for expired records on subsequent use, including after disable.
Use purge to remove retained evidence immediately.

### Observed host inputs

Fresh synthetic fixtures on Codex CLI 0.172.0 and Claude Code 2.1.332 exposed
exact multiline submissions through `UserPromptSubmit`. Codex included
`session_id` and `turn_id`. Claude Code included `session_id` and `prompt_id`.
The adapter uses pseudonymous forms of those identifiers for prompt and Stop
correlation. Claude can also invoke `UserPromptSubmit` for an internal
notification on the same prompt ID. Repeated callbacks on that ID are marked
as gaps and their text is omitted. Use a fresh session after refreshing the
Codex plugin or changing the Claude plugin directory.

The callback observes the submission before model delivery. Both hosts load
their local rule files independently and expose no ordered assembled system,
developer, rule, plugin, or tool-result messages in these callbacks.
`SubagentStart` exposes lifecycle identifiers. The delegated tool input is
independent of the child’s assembled request. The adapter does not copy it,
tool output, the assistant’s final response, or any transcript. Prompt events
carry partial coverage and a gap event identifies unavailable context.
Antigravity and other host executables are unqualified for prompt capture.

The launcher forwards the public claim reference, tix and run identifiers
to CLI subprocesses. Hook events carry the host-reported session and turn.
A command whose host does not supply turn metadata can be joined at the run
level. For a launch for one tix with a revision-specific prompt, set the optional
`TIXOLOGY_TRACE_REVISION` to the actual revision provided in that prompt. The worker loop uses the revision in each claim.
A Stop update kept in the outbox retains that run and turn on delivery retry.

Run linked-worktree qualification inside an isolated macOS VM with authenticated
Codex and Claude Code and disposable SQLite and Keychain state. It checks the exact submitted
text before and after a real tix revision, an independently injected rule,
recorded coverage gaps, private and aggregate exports, and signed completion.
For Codex turns, workflow proposals, and hook probes, supply a dedicated QA credential in
`TIXOLOGY_QA_CODEX_API_KEY`. The tools install into a fresh home and pass the
credential to Codex execution only.

```sh
TIX_QA_MACOS_VM=1 python3 qa/live_agent_trace.py /absolute/path/to/tix /absolute/path/to/tixology-native
python3 qa/probe_agent_hooks.py
```

See the [Codex hook protocol](https://developers.openai.com/docs/hooks) and
[Claude Code hook protocol](https://code.claude.com/docs/en/hooks).

## Explicit completion and a fresh session

After verifying the work, a trusted launcher can set `TIXOLOGY_TURN_STATE=completed` for a dedicated one-prompt review run on the current binding. The opt-in applies to the first distinct Stop update in that run and is consumed once per binding. Keep this variable unset for ordinary sessions. Use `TIXOLOGY_TURN_COMMENT` to set a comment you intend to share with tix readers.

```sh
TIXOLOGY_TURN_STATE=completed TIXOLOGY_TURN_COMMENT='Verified the requested work.' \
  python3 "$plugin/scripts/agent-launch.py" -- claude --plugin-dir "$plugin" -p 'Summarize the verified work.'
```

Confirm accepted delivery and `completed` in `tix status TICKET_ID` before starting a new tix. A host launch without a resume flag opens a fresh conversation. To continue the existing conversation, use an exact session ID that the startup hook recorded for the original binding while its claim remains live. Use `codex resume SESSION_ID`, `claude --resume SESSION_ID` or `agy --conversation SESSION_ID` after the launcher’s `--` separator. The launcher checks the recorded host, project, tix and claim and then refreshes the context. Open a fresh conversation if the host has no recorded session for that binding or if the refreshed ontology or pinned rules differ from the snapshot previously delivered to that conversation.

## Run a headless worker

Select a scoped worker identity and a private state directory outside the
checkout. Launch your chosen host's ordinary noninteractive command without a
resume or continuation flag.

```sh
mkdir -p -m 700 "$HOME/.local/state/tixology/worker"
python3 "$plugin/scripts/agent-launch.py" --loop "$HOME/.local/state/tixology/worker" -- \
  claude --plugin-dir "$plugin" -p \
  'Read $TIXOLOGY_CLAIM_CONTEXT and check the status of the tix. Complete the work and verify the result. When it is done, call python3 "$TIXOLOGY_TURN_HOOK" prepare-completion "Summarize the verified result here." Then finish the turn.'
```

The supervisor waits using `claim-next --wait` and reads signed intake. For an
ordinary claim on a server advertising `detached-review-v1`, intake directs the
worker to prepare independent review or an explicit hold:

```sh
python3 "$TIXOLOGY_TURN_HOOK" prepare-review-handoff FULL_GIT_SHA "Verification evidence"
python3 "$TIXOLOGY_TURN_HOOK" prepare-hold-handoff NEXT_OWNER_PUBLIC_KEY "Reason for the hold"
```

Choose the operation that applies. In a negotiated ordinary worker session,
`review-ready` also prepares the review handoff. Older servers and
non-supervised hosts retain the existing signed readiness route. Use
`prepare-completion` only when completing the tix.

An operator can set `TIXOLOGY_HANDOFF_CHECKPOINTS` to a private shared archive
that the independent reviewing host can access. Preparing a handoff then
requires a clean checkout and stores a self-contained bundle for the selected
commit and its reachable history. The hook verifies the bundle in an empty
Git repository and includes its locator and SHA-256 in signed evidence.
`TIXOLOGY_HANDOFF_CHECKPOINT_MAX_BYTES` sets the per-bundle maximum, which
defaults to 256 MiB. Use a dedicated, access-controlled archive and retain
bundles until the independent reviewer and any successor no longer need them.

The worker submits a prepared handoff after the host exits successfully and
the activity and Stop deliveries are acknowledged. It starts a fresh host
only after the signed service receipt confirms release of the exact prior
claim. If the reply is lost, the worker looks up the exact durable receipt.
A worker restart reconciles that operation before admitting additional work.
A crash, unacknowledged delivery, or ordinary Stop leaves the claim available
for recovery. The signer stays attached to the supervisor across sessions.
Use `--max-tickets N` before `--` to stop after a finite number of accepted
completions or handoffs.

#### Recover an armed submission for a rejected legacy head

Use this procedure when a worker has a live claim and the armed submission
still identifies the exact head rejected by legacy review. Keep the original
worker state directory. Use a CLI and server that support signed revision
reads with `proposal_generation`.

The coordinator must propose a later revision to the current holder. Put the
new full Git SHA in `document.artifact_head` of that revision. From the
original worktree, use the original worker signer and retained binding to read
the pending revision. Then acknowledge that exact revision.

```sh
tix status "$TICKET"
TIXOLOGY_TURN_BINDING="$RETAINED_BINDING" tix claim-next
TIXOLOGY_TURN_BINDING="$RETAINED_BINDING" tix ack "$TICKET" --revision "$NEW_REVISION"
```

Use the operation ID from the launcher's `Retained armed handoff` message.
If an earlier launcher version did not give the operation ID, start the
updated loop with the same worker state directory to get this message.
Run the usual fresh host command with the same signer and state directory.
Add the recovery option before the host command separator.

```sh
python3 "$plugin/scripts/agent-launch.py" --loop "$WORKER_STATE_DIRECTORY" \
  --recover-review-handoff "$OLD_OPERATION" "$NEW_REVISION" "$NEW_HEAD" -- \
  codex exec
```

Recovery checks that the same holder still owns the exact lease and
acknowledged the coordinator's proposal. It checks for the specific HTTP 409
legacy rejection and HTTP 404 for the original operation's receipt. The fresh
host must verify the authorized head, prepare its review submission and finish
with an accepted informational Stop. The launcher repeats the checks before
it arms the replacement. It exits after the receipt confirms release.

If the host fails before the replacement is armed, repeat the recovery
command. If the replacement is armed and its reply is interrupted, start the
usual loop to reconcile that operation. Keep the private `recovery-*.json`
file with the incident evidence. The file contains the original intent, the
proof and the replacement intent. Use the signed receipt to confirm release.
If the original receipt exists, use the usual loop to reconcile it.
If a later proposal blocks the replacement, the launcher keeps the armed
replacement. When the later revision is still pending, its author can
withdraw it with `tix withdraw "$TICKET" --revision "$LATER_REVISION"`.
Then start the usual loop to retry the armed replacement on the same lease.
If the holder already acknowledged the later revision, keep the armed record
and give the coordinator the signed status and receipt lookup result.

When a managed worker invokes `codex exec` directly, the launcher checks the scoped
signer and runs a signed read in Codex's configured command executor before
each claim. After the claim, it checks the inherited binding and lease and
reads the assigned tix through that executor before starting the turn.
Run from the enrolled worktree. Omit the inline prompt to use the generic
`tix claim-next --wait` bootstrap. It requires a CLI that supports read-only
claim retrieval from the supervisor's binding. An explicit inline prompt
keeps the ordinary launch behavior. Supported options include `-c`, `--enable`, `--disable`, `--strict-config`, `--ephemeral`,
`--json`, and the read-only and workspace-write sandbox selections. The
launcher stops on options it cannot mirror, including a separate configuration
profile, a working-directory override, and a prompt read from stdin. On macOS,
the launcher requests `session run --no-prompt` when it opens a signing session
for a managed Codex worker.

If the launcher reports `Signing preflight blocked`, check the signer and a
signed read from inside the actual worker shell before starting work again.
When a host policy blocks the socket, use an authorized worker profile
with an enforced Unix socket allowlist. On macOS the
[pool startup command](skills/phase-dependency-review/SKILL.md#start-a-build-pool)
uses `scripts/codex_inventory_lock.py` inside the signer session to select the
existing inventory lock. Give the worker write access only to that file for
synchronization. Keep inventory updates with the supervisor and broker.
Run `python3 -B qa/codex_preflight_contract.py` in the repository to test
the installed Codex version with disposable sockets and a mock signer.
The probe prints the version it tested. For Codex CLI 0.178.0 on macOS, the
`network_proxy` feature enforces the exact ephemeral signer socket entry.
Use the HTTP proxy with SOCKS disabled and an allowlist for the authorized
project host. Full proxy mode supports Tixology's signed writes through a TLS
tunnel. Confirm the profile denies an unrelated socket and host. Preserve the
tix-scoped identity. If a binding was retained, resume that live
claim in an eligible host with the same signer or arrange reassignment with
the coordinator. [Codex permission profiles](https://learn.chatgpt.com/docs/permissions).

A fresh process with a fresh conversation gives the successor an empty prior
conversation. The Stop hook protocols provide responses to allow or continue
a turn. For interactive context management, Claude Code offers `/compact`
and `/clear`, with separate before and after compaction hooks. Antigravity
offers `/compact` and `/clear` as host commands. Codex App Server exposes
`thread/compact/start` to the client controlling the thread. The worker
uses fresh host sessions after verifying completion.
[Claude Code hooks](https://code.claude.com/docs/en/hooks),
[Claude Code context commands](https://code.claude.com/docs/en/troubleshooting),
[Antigravity compaction](https://antigravity.google/docs/commands/compact/),
[Antigravity CLI controls](https://antigravity.google/docs/cli/using),
[Codex App Server](https://developers.openai.com/codex/app-server).

## Collect Codex command history

Set `TIXOLOGY_DEBUG_COMMAND_HISTORY=1` before you start a claim-bound launcher
with `codex exec --json`. The launcher reads completed command events from
the JSONL stream. It continues to send the Codex stdout stream to the caller.
If you do not set the variable to `1`, the launcher starts Codex with its
usual stdout and does not read its command events.

The command record contains a name from a fixed list and a redaction marker.
For Tix, the name can include a recognized top-level subcommand so repeated
failures can be grouped. For other unrecognized commands, the record contains only the redaction marker. The
collector discards command arguments, paths, the environment and command
output before it writes the record. It uses the local time when it reads
the completion event. Codex exec does not supply the command duration.
The collector keeps the reported exit code or signal. It does not interpret
a positive exit code as a signal number. A completed item without a usable
exit code or signal adds a coverage gap.

The collector accepts lines of up to 1 MiB and up to 4,096 distinct command
items per launch. It records a coverage gap when these limits prevent
collection. The collector does not read session files to recover events
from before a crash or from an unsupported host mode.

If stdout closes early or the collector reaches its shutdown deadline, the
launcher records missed items and their observed time range before it sends
the end-of-run event. If it cannot save that coverage gap, the run outcome
stays unknown. The installed-launcher fixture uses a disposable credential
store and a local Codex response provider to check command delivery and the
complete stdout stream for enabled, unset and empty collection settings.

The activity outbox sends records with the original run ID and tix
generation. The tix CLI signs each delivery. If a delivery fails, the outbox
can retry the stored record with the same event ID. The service returns the
same receipt if it already accepted the record. If the original claim is
stale, the service rejects a new append and the outbox marks it undelivered.

## Inspect or retry updates

```sh
python3 "$plugin/scripts/turn-update.py" status
python3 "$plugin/scripts/turn-update.py" retry
```

Use the original worktree or explicit identity and the same claim binding as the failed run. The outbox keeps the original comment and state for retries. Later Stop hooks also attempt pending updates. The service deduplicates repeated delivery. A transport failure, rate limit, or unavailable service leaves an update pending. Invalid input or an application rejection stays visible as `rejected` in `status`. A stale or reassigned lease will reject a new update even if the same tix is claimed again later.

The `tix turn-update --stdin` exit status is 0 for acknowledgement, 1 for an application error, 2 for invalid input, and 3 for a retryable failure. The hook records acknowledged updates as `accepted`. Check `status` when the host reports a hook error.

## Verification

Run `python3 qa/agent_turn.py` from the repository root for the adapter tests.
Run `python3 -B qa/plugin_discovery.py` with Codex on PATH to check skill discovery.
The test installs the checkout in a temporary Codex home and reads the enabled skills from a fresh Codex process.
It also runs the installed hook commands in an unmanaged workspace and checks for Tix calls and state.
To smoke-test the phase review skill, install the current checkout in an isolated Codex home.
Use a fresh session to rehearse a scoped ontology proposal, reviewer reconnect and stale replacement in a disposable project.
Use the [tix loop](../../docs/task-loop.md#continuous-ontology-review) to verify the independent signers and recorded outcomes.
The live test uses the installed host binaries and disposable native service and keystore.

```sh
TIX_QA_MACOS_VM=1 python3 qa/live_agent_turn.py /absolute/path/to/tixology /absolute/path/to/tixology-native
```

Run the live test in an isolated macOS VM with a dedicated `TIXOLOGY_QA_CODEX_API_KEY` for Codex and signed-in Claude Code and Antigravity. The test refuses to prepare a Keychain on physical Macs. Select a subset with one `--host` flag per host. It stages Codex in a disposable configuration, uses a per-launch Claude plugin, and installs and removes a temporary Antigravity plugin. Use it when Antigravity's `agent-turn` plugin is absent. Add `--worker-loop` to exercise two fresh Claude Code sessions under one supervised scoped identity.

To measure intake traversal, point `TIXOLOGY_TEST_URL` at a disposable service
and run `cargo test --locked --manifest-path qa/Cargo.toml --test agent_context
claim_context_profile -- --ignored --nocapture` on native SQLite and local
workerd. On macOS 26.6 arm64 with debug service builds, the signed fixture
read 128 specification nodes in seven pages in 126 ms on native and 95 ms on
workerd. At the 2,048-node traversal limit, 103 pages took 4.52 s and 2.53 s,
respectively. This API fixture times signed traversal and excludes host startup.

Run the live delegation test in the same VM with signed-in Codex and Claude Code.

```sh
TIX_QA_MACOS_VM=1 python3 qa/live_agent_workflow.py /absolute/path/to/tix /absolute/path/to/tixology-native
```

A fresh Codex session uses a suggest-only profile and runs `tix suggest`. A fresh Claude Code session uses an approve-only profile and lists and approves the proposal. The test requires a successful Codex command exit, verifies both signers in the service audit, confirms the pending proposal cannot be claimed, and checks that a separate worker can claim the approved follow-up.


### Review recovery after a build

The coordinator passes the same `TIXOLOGY_RECOVERY_RUN_ID` to all workers. It reviews both project and checkout-local journals after execution, even after a successful phase. The [phase dependency review skill](skills/phase-dependency-review/SKILL.md#review-recovery-after-execution) includes the commands. With the worker’s turn binding selected, `scripts/turn-update.py recovery-status` reports outbox lock counts. The existing `status` command shows each row’s delivery state.

### Submit an attended recovery

Use attended recovery when the original provider has stopped and its work lease is still valid.
Keep the original checkout, turn binding, host receipt, and saved authored diff.
Use a separate clean checkout at the exact commit that passed independent review.
Use a private archive outside this checkout.

Put these arguments in the Bash array `prepare_args`.
Run `scripts/attended-recovery.py prepare "${prepare_args[@]}"`.

- `--binding` gives the absolute path of the original turn binding.
- `--checkout` gives the absolute path of the clean checkout.
- `--archive` gives the absolute path of the private checkpoint archive.
- `--path` and `--revision` identify the exact task path and work revision.
- `--base` gives the full commit ID of the original base.
- `--preservation` gives the full commit ID of the commit that contains the saved diff.
- `--head` gives the full commit ID that passed independent review.
- `--saved-diff` gives the path of the saved binary, full-index Git diff.
- `--attendee` gives the name of the person who attends for the original signer.
- `--review-evidence` identifies the independent review of the exact head.

Save the JSON output as `prepared.json`. The output includes the evidence and its SHA-256 digest.
The command checks the saved diff against the preservation commit.
The command also checks that the saved diff can be reversed at the reviewed head.

### Use a landed derivative for attended recovery

Use this option only when an earlier tested capture has an independently reviewed transformation.
Keep the original capture and its complete binary, full-index Git diff.
Keep the SHA-256 that was confirmed for that diff at capture.
Use the original capture commit for `--preservation`.
Use the original capture parent for `--base`.
Use a clean checkout at the exact independently reviewed product head.
Keep the checkpoint archive outside the original binding directory.
Make sure that the checkout has the original capture, transformation, reviewed head, and landed squash in its Git history or object database.
Add all three arguments to `prepare_args`.

- `--saved-diff-sha256` gives the full SHA-256 confirmed at capture.
- `--transformation` gives the full commit ID of the preservation change on the product branch.
- `--landed` gives the full commit ID of the landed squash.

Use `--review-evidence` to identify the independent review of the transformation and the exact product head.
The command checks the saved diff bytes and checks reversal at the original capture.
It finds the parents of the transformation commit and the squash.
It checks that the reviewed head includes the transformation in its history.
It also checks that the squash has the same tree as the reviewed head.
The command verifies the two checkpoint bundles separately.
The evidence contains the manifest JSON and its SHA-256.
The manifest records the two checkpoints, their paths, sizes, heads, trees, and digests.
It also records the Git bases, the ancestry checks, and the transformation diff digests.

Before approval, compare the original checkpoint with the retained capture evidence.
Review the changes from that capture through the transformation and any later product or qualification changes.
Verify the exact review head and the squash against the merge record.
Record this independent decision with the manifest SHA-256 in the approval statement.
Use the same approval and submission steps for either checkpoint option.
For closeout, use the exact reviewed head for `artifact_head`.
Use the verified squash for `merge_commit`.

### Approve and submit attended recovery

The approval signer must have `read` and `approve` authority on the task path.
Verify the attendance, saved diff, checkpoint, and independent review record.
Use a unique approval operation ID.
Set `approval_statement` to the evidence from these checks.

```sh
origin=$(jq -er .origin prepared.json)
project=$(jq -er .project prepared.json)
ticket=$(jq -er .task_id prepared.json)
jq --arg operation_id "$approval_id" --arg approval "$approval_statement" \
  'del(.origin, .project, .task_id, .evidence) + {$operation_id, $approval}' prepared.json |
  tix --origin "$origin" --project "$project" request POST \
    "/tasks/$ticket/detached-review/recovery-approval" --json -
```

Run `submit` from the original signer's managed enrollment.
Use the same arguments that you used for `prepare`.
Add `--approval` with the approved operation ID.
Set `TIXOLOGY_TURN_BINDING` to the original binding before you start the signing session.

```sh
tix --origin "$origin" --project "$project" session run --attended-recovery -- \
  python3 /absolute/path/to/attended-recovery.py submit "${prepare_args[@]}" --approval "$approval_id"
```

If the response is lost, repeat the same command with the same arguments.
Keep the retained `binding.json.attended-recovery` file for receipt replay.
After signed submission, use the detached review decision and operations closeout.
Recovery approval authorizes submission only.

## Read a staged repository ontology

Install agent-turn 0.11.0 or later on workers before publishing the canonical
specification as staged RDF. Staged intake carries source metadata. Older
plugins cannot follow its staged reader automatically. Existing small sources
continue to supply inline Turtle.

The launcher lists on-demand reads for the sources in its signed private claim
context. A typical command for the canonical repository specification is

```sh
python3 "${TIXOLOGY_TURN_HOOK%/*}/read-ontology.py" --destination /spec/repository/ -- specification
```

The helper reads the exact version recorded in the assignment and authenticates
each part with the current worker signer. It prints the reassembled visible
Turtle after all parts are checked. An inaccessible or unavailable revision
exits with an error before producing the graph.

### Code index freshness

`TIX_CODE_INDEX_DIRTY=1` enables advisory edit paths on bound Codex and
Claude turns. The default is off. `code_index_cache.lookup` verifies
worktree inputs before it returns readable artifact bytes.

### Default local code search

Use `tix code search` by default in Tixology checkouts. The
[code-search skill](skills/code-search/SKILL.md) uses the modular Rust
`tixology-code-search` crate with a live incremental worktree cache in the Git
directory. It requires no `rust-analyzer` installation, indexes dirty
working-tree edits immediately, and covers Rust, Python, JS/TS, Shell, SQL,
Markdown, and Turtle ontology files.

Pass `--strict-manifest` only when you explicitly need the legacy verified v2
`docs/ontology/code/manifest/root.json` index. Use `tix search` for
server-side specification/history ontologies, tickets, comments, and memory;
use Semble for semantic similarity outside indexed languages; and use Grep for
exhaustive literal matches.

`qa/code_search_benchmark.py` and `qa/code_performance_budgets.py` measure the
legacy v2 manifest path by passing `--strict-manifest`. Keep their full JSON
outputs outside the checkout.

### Search telemetry, improver, and published benchmarks

`.tixology/code-search.json` enables bounded, privacy-safe search debug
telemetry and the optional, self-stopping Code Search Improver agent for this
repository.

- Control telemetry with `tix code telemetry status|enable|disable|tail|clear`.
- Control the improver with `tix code improver status|enable|disable|reset|run|watch`.
- Every improver ticket requires generalizable changes, reproducible before/after
  proof with zero held-out regression, and an updated comparative benchmark.
- After `6` consecutive no-improvement runs (default, configurable), the
  improver automatically disables both telemetry and itself and records an
  auditable convergence state.
- Published comparative results (`tix` vs `semble` vs `rg`, plus unified search
  on SQLite and local `workerd`) are tracked in `docs/benchmarks/code-search.md`
  and `docs/benchmarks/code-search.json`. Every search or ontology improvement
  ticket and PR must re-run
  `python3 -B qa/code_search_comparative_benchmark.py --update-published` and
  preserve previous commit-tagged rows in the progression history table.

## Worker Dev Containers

Use [devcontainer-setup](skills/devcontainer-setup/SKILL.md) by default for
new worker images and Dev Container updates. The skill adapts the supplied
Compose starter to the repository or extends an existing profile. It checks
toolchain pins, workspaces and credentials before testing.

## Private dashboard invitations

Use [dashboard-invite](skills/dashboard-invite/SKILL.md) when the requesting
user asks for a dashboard link. An approved chat host must supply a dedicated
private delivery channel. See the [host contract](../../docs/workflow/browser-dashboard-design.md#private-invitation-delivery).

## Per-project status dashboard

Use [project-status-dashboard](skills/project-status-dashboard/SKILL.md) for a
read-only summary of in-process and queued tasks with dwell times, age, exact
ISO timestamps, phase or task drill-down, and deep links to the browser
dashboard.

## Pool updates

Inspect a managed pool or one slot with Python 3.11 or newer. Set
`PLUGIN` to the verified agent-turn installation and `pool` to the
absolute native-pool or build-pool directory.

```sh
python3 -I -B "$PLUGIN/scripts/pool_rollout.py" status "$pool"
python3 -I -B "$PLUGIN/scripts/pool_rollout.py" status "$pool/slot-1/loop"
```

The JSON `slots` array reports the local taint and the presence of claim,
operation, binding, admission and drain records. This read takes no locks,
runs no signer and can race a worker. A missing or unsafe slot loop stops
the whole report. Check signed assignment state before
acting. A clear snapshot cannot prove that a slot is idle. A claim marker
without an operation record requires independent reconciliation. Preserve
the marker and any binding. Never retry a claim on the strength of this
snapshot.

Start one-ticket build and native slots outside a signing session with
`python3 /path/to/agent-turn/scripts/pool_rollout.py run-session /absolute/slot/loop -- COMMAND`.
Supply the usual enrolled identity and project environment. The wrapper
starts the command in its own signing session. When that session exits
with an interrupted first claim, the wrapper tries recovery through a
fresh signer session. It starts the worker one more time only after the
server confirms the exact attempt had no assignment and the slot has no
taint or retained work.

Before the first claim, the worker registers the outer supervisor with
`tix credentials attach --pid PID --require-worker` through its signing
session. This keeps the enrolled credential available between broker
processes. Install the matching CLI before starting the updated wrapper.
If registration fails, the worker exits before attempting a claim. Check
the enrolled worker identity and the supervisor process before relaunching.
Keep existing claim markers and bindings for reconciliation.

For manual recovery, stop the slot, enter its worktree, and open a fresh
signing session for the same enrolled signer and project. Run
`python3 /path/to/agent-turn/scripts/pool_rollout.py recover-admission /absolute/slot/loop`
inside that session. Recovery records a signed server response and clears
the marker only after the server has fenced the exact unassigned attempt.
If the server reports an assignment, preserve the marker and reconcile the
lease. An interrupted recovery request can be retried with the same marker.

This operation requires both a client and server with managed admission
receipts. Recover within 24 hours of the operation's expiry. An older
marker without an operation ID or a retained claim binding stays fenced
for coordinator review. Recovery preserves any existing taint.

Use Python 3.11 or later. New launches with `agent-launch.py --loop` under
`build-pool/<slot>/loop` or `native-pool/<slot>/loop` are managed automatically.
For another private absolute loop path add `--managed-pool`. Start older workers
once with the new launcher after they finish. Held native launches and explicit
reconciliation commands stay bound to their original authorization.

A change in CLI bytes, launcher scripts, manifest or staged Codex release
requests a drain before the next claim. The supervisor keeps the signing
session and starts a fresh worker with the original arguments. Signer and
release checks still apply. A ticket already admitted (including a pending
claim request) finishes first. Idle workers check for updates every quarter
second and poll for work every 15 seconds. A ticket limit applies across
restarts. Exhausted or failed workers exit. No new slots are provisioned.

Set PLUGIN to the installed agent-turn directory. Request a drain for one
slot or every existing slot in a pool. A request acknowledges the taint,
not completion. A fresh generation consumes all requests pending at startup.

```sh
pool="$HOME/.local/state/tixology/build-pool"
python3 "$PLUGIN/scripts/pool_rollout.py" drain "$pool"
python3 "$PLUGIN/scripts/pool_rollout.py" drain "$pool/slot-1/loop"
```

For an emergency only, replace `drain` with `immediate`. This sends TERM to
the supervised worker process group, escalates to KILL after one second and
counts interrupted work against the limit. It cannot revoke a remote claim.
New claims pause while a binding or `.pool-claiming` remains. Stop the
supervisor, inspect signed Tix status, the worktree, exit receipt and outbox
with the enrolled signer. Use the existing Stop or review recovery command
where applicable. An interrupted claim request may have succeeded without a
local binding. Confirm its disposition with the coordinator before moving
the marker and any settled state into private evidence outside the loop.
Restart with the original enrollment. Never discard an unresolved binding.

## Autonomous fleet role skills

Each autonomous fleet role has a dedicated skill under `skills/` with its
signer boundary, least-privilege grants, CLI commands, and escalation rules:

- [`agent-turn:fleet-builder`](skills/fleet-builder/SKILL.md)
- [`agent-turn:fleet-reviewer`](skills/fleet-reviewer/SKILL.md)
- [`agent-turn:fleet-review-fixer`](skills/fleet-review-fixer/SKILL.md)
- [`agent-turn:fleet-integrator`](skills/fleet-integrator/SKILL.md)
- [`agent-turn:fleet-release-agent`](skills/fleet-release-agent/SKILL.md)
- [`agent-turn:fleet-orchestrator`](skills/fleet-orchestrator/SKILL.md)
- [`agent-turn:fleet-agent-doctor`](skills/fleet-agent-doctor/SKILL.md)
