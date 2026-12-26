# Workflow operating inventory

Use this inventory with the [task loop](../../docs/task-loop.md) and the
[agent-turn plugin instructions](../../integrations/agent-turn/README.md).
The inventory gives the purpose of each entry point. Use the server response
for the permitted next action. A package or an inventory entry gives no
authority to a local user or plugin.

## Package operations

The keys give the package, transition and operation in that order. Both
packages have version `1.0.0`. A signed review supplies a decision to the
applicable transition. The package supplies the selection rules.

| Key | Type | Procedure |
| --- | --- | --- |
| `predetermined-tree/accept-phase-transition/reviewPhaseDependencies` | Package | Use the signed phase dependency review as evidence for enrollment. |
| `predetermined-tree/enroll-transition/enrollWorktree` | Package | Use the worktree enrollment evidence to open artifact submission. |
| `predetermined-tree/submit-transition/submitArtifact` | Package | Use the submitted artifact as evidence for ontology review. |
| `predetermined-tree/approve-ontology-transition/reviewOntology` | Package | Use the independent artifact decision as evidence for tix review. The reviewer uses `tix workflow review TASK ontology`. |
| `predetermined-tree/approve-tix-transition/reviewTix` | Package | Use the independent tix decision as evidence for integration. |
| `predetermined-tree/integrate-transition/integrate` | Package | Use integration evidence to open closeout. |
| `predetermined-tree/closeout-transition/closeout` | Package | Use integration evidence to complete the workflow. |
| `suggestion-pool/accept-suggestion-transition/reviewTix` | Package | Use the signed suggestion decision as evidence for enrollment. |
| `suggestion-pool/enroll-transition/enrollWorktree` | Package | Use the worktree enrollment evidence to open artifact submission. |
| `suggestion-pool/submit-transition/submitArtifact` | Package | Use the submitted artifact as evidence for ontology review. |
| `suggestion-pool/approve-ontology-transition/reviewOntology` | Package | Use the independent artifact decision as evidence for tix review. The reviewer uses `tix workflow review TASK ontology`. |
| `suggestion-pool/approve-tix-transition/reviewTix` | Package | Use the independent tix decision as evidence for integration. |
| `suggestion-pool/integrate-transition/integrate` | Package | Use integration evidence to open closeout. |
| `suggestion-pool/closeout-transition/closeout` | Package | Use integration evidence to complete the workflow. |

## Skills

| Key | Type | Procedure |
| --- | --- | --- |
| `skill/access-recovery` | Adapter | Request the missing project permission in a private channel. Verify access before you retry the blocked task. |
| `skill/code-search` | Adapter | Use `tix code search` by default in Tixology checkouts to find symbols, files, and linked specification capabilities via the Rust `tixology-code-search` crate. |
| `skill/dashboard-invite` | Adapter | Use the authorized issuer and the private host channel to send, replace or cancel a read-only invitation for the confirmed scope. |
| `skill/devcontainer-setup` | Adapter | Fit the worker image to project toolchains and verify the isolated workspace. |
| `skill/ci-setup` | Adapter | Prepare and verify approved deterministic CI profiles without executing project hooks. |
| `skill/fleet-agent-doctor` | Adapter | Run read-first Agent Doctor diagnostics, classify external outages versus harness bugs, and file redacted investigation proposals. |
| `skill/fleet-builder` | Adapter | Execute assigned delivery tickets inside an isolated builder slot with read and claim grants only. |
| `skill/fleet-integrator` | Adapter | Merge independently accepted pull requests conditionally, publish Dev ontology batches, and close out detached reviews. |
| `skill/fleet-orchestrator` | Adapter | Supervise fleet slots, exact-ID queue routing, delegable grants, release-notes dispatch, and the push and PR broker. |
| `skill/fleet-release-agent` | Adapter | Prepare release-notes pull requests and verify official releases from an isolated environment. |
| `skill/fleet-review-fixer` | Adapter | Apply review fixes, update pull requests and ontology files, and resubmit fresh commit SHAs without self-approval. |
| `skill/fleet-reviewer` | Adapter | Run independent code and ontology reviews with a disjoint reviewer signer and deterministic ReviewRecord attestations. |
| `skill/manage-agents` | Adapter | Check the operator scope and signed controls for the selected host. Use the same operation ID to check the result after a disconnect. |
| `skill/phase-dependency-review` | Human decision | Review phase prerequisites and record the decision for `reviewPhaseDependencies`. Route separate ontology decisions to the independent reviewer. |
| `skill/project-status-dashboard` | Adapter | Read the per-project status summary of in-process and queued tasks with dwell times and deep links to the interactive browser dashboard. |
| `skill/record-findings` | Adapter | Record evidence on the authorized tix or send a proposal for independent review. Use scoped memory for a reusable fact. Read the saved record before handoff. |
| `skill/tix-knowledge` | Adapter | Use a narrow signed lookup to answer an open question. Check the source. Record a reusable fact with evidence and a finite lifetime when the scope permits it. |
| `skill/worktree-setup` | Adapter | Use the authorized enrollment command to configure the worktree for `enrollWorktree`. |

## Hooks

[Codex and Claude Code](../../integrations/agent-turn/hooks/hooks.json) use the
same eleven command declarations. The `hook/claude/` inventory keys apply to both
hosts. [Antigravity](../../integrations/agent-turn/hooks.json) uses the four
`hook/native/` declarations. Its event payload and context output have different
fields. These manifests ship in agent-turn 0.27.0.

| Key | Type | Procedure |
| --- | --- | --- |
| `hook/native/PreInvocation/turn-update.py comments --assigned-hook` | Adapter | Read later tix comments for the bound claim. |
| `hook/native/PreToolUse/path_policy_hook.py` | Adapter | Check signed policy before a tool reads or changes repository files. |
| `hook/native/SessionStart/intake-hook.py --assigned-hook` | Adapter | Load the bound tix context. |
| `hook/native/Stop/turn-update.py stop --assigned-hook` | Adapter | Record the turn outcome for the bound claim. |
| `hook/claude/PostToolUse/commit-notification-hook.py` | Adapter | Check for commit notices on the current file footprint. |
| `hook/claude/PostToolUse/turn-update.py comments --assigned-hook` | Adapter | Read later tix comments for the bound claim. |
| `hook/claude/PostToolUse/memory_hook.py` | Adapter | Deliver eligible project memory to the verified assigned session. |
| `hook/claude/PreToolUse/path_policy_hook.py` | Adapter | Check signed policy before a tool reads or changes repository files. |
| `hook/claude/PreToolUse/memory_hook.py` | Adapter | Deliver eligible project memory to the verified assigned session. |
| `hook/claude/SessionStart/commit-notification-hook.py` | Adapter | Start or resume the local commit feed for the verified logical session. |
| `hook/claude/SessionStart/intake-hook.py --assigned-hook` | Adapter | Load the bound tix context. |
| `hook/claude/SessionStart/memory_hook.py` | Adapter | Deliver eligible project memory to the verified assigned session. |
| `hook/claude/SessionStart/path_policy_hook.py` | Adapter | Start path policy for a managed role. Restore applicable obligations after a context reset. |
| `hook/claude/SessionStart/trace-hook.py --assigned-hook` | Adapter | Record the start of the session when trace collection is enabled. |
| `hook/claude/Stop/turn-update.py stop --assigned-hook` | Adapter | Record the turn outcome for the bound claim. |
| `hook/claude/SubagentStart/trace-hook.py --assigned-hook` | Adapter | Record the start of a subagent when trace collection is enabled. |
| `hook/claude/UserPromptSubmit/commit-notification-hook.py` | Adapter | Check for commit notices on the retained file footprint. |
| `hook/claude/UserPromptSubmit/trace-hook.py --assigned-hook` | Adapter | Record prompt activity when trace collection is enabled. |
| `hook/claude/UserPromptSubmit/memory_hook.py` | Adapter | Deliver eligible project memory to the verified assigned session. |

### Assignment entry points

| Entry point | Ordinary launch | Managed or explicit invocation |
| --- | --- | --- |
| Direct host startup | The installed hooks return empty output objects without activation, including with inherited legacy selectors. | The supervisor supplies a private launch receipt plus the binding, intake and optional trace selectors. |
| agent-launch.py | An explicit call to this wrapper can select a workspace identity and open a signing session before there is a binding. | An attached launch can load signed intake for an existing claim. Loop mode starts the supervisor and delegates the assigned launch. |
| worker_loop.py | The launcher imports this module. It is a supervisor entry, outside the host hook path. | The loop waits for a claim, builds its bound context, starts a host and verifies the result. |
| pool_rollout.py | The operator requests a drain or immediate restart for private slots. | The supervisor starts a new worker on update and guards admission across restarts. |
| phased-worker.sh | Run this provisioning command from the configured operator checkout. | It creates a scoped signer and writes the identity pointer before assignment. |
| role_standby.py | Start this supervisor explicitly with a private role plan. | It opens role-specific sessions, waits for work, retains claims and launches assigned workers. |
| attended-recovery.py | Run this recovery command with evidence for a specific retained claim. | It checks the binding, revision and artifact, then reconciles through the signer for that claim. |

The launchers use [intake](../../integrations/agent-turn/scripts/intake.py),
[signer selection](../../integrations/agent-turn/scripts/tix_command.py) and
[lease heartbeat](../../integrations/agent-turn/scripts/lease_heartbeat.py).
Activity, trace, detached handoff, code-index and preflight modules are called
by a launcher or a registered hook. They have no separate host registration.
Explicit ontology, review and observation commands have their own caller and
authority checks. The [native pool alias patch](../../deploy/native-pool/plugin-hook-alias.patch)
checks Codex trust for the exact hooks in the reviewed package. It accepts an
older package when its six reviewed hook entries match.

### Host versions and reset surfaces

The versions below identify the executables available at this inventory snapshot.
The fixture runs the plugin commands with synthetic events. Native hook
delivery, model behavior and reset acknowledgment require live qualification.

| Host | Local version | Current surface | Qualification gap |
| --- | --- | --- | --- |
| Codex | 0.177.1 | Shared manifest. Intake returns startup context and records a session receipt. The launcher verifies native hook trust for managed execution. Path policy checks tool calls and restores obligations after a clear or compaction. | Verify native reset delivery before the next assignment. |
| Claude Code | 2.1.332 | Shared manifest. The launcher writes an appended prompt file. SessionStart records a receipt and Stop delivers the outcome. Path policy checks tool calls and restores obligations after a clear or compaction. | Verify native reset delivery before the next assignment. |
| Antigravity | 1.5.29 | Native manifest. Fully idle Stop reads the transcript for the current user step. PreInvocation can inject a comment notice. | Trace hooks and reset acknowledgment are absent from this manifest. Qualify stop and continuation separately. |
| OpenCode | 2.4.6 | No adapter, hook declaration or mod in this plugin. | Add a worker adapter. Verify compaction completes before the next prompt. |

### Activation and generation

The registered commands check for activation before they read the environment
selectors for project work. The launcher records the exact host process,
workspace, project, claim, generation, signer and intake revision. A signed
context read must still report the same revision. A signed status read must
still report the same owner and generation. New session startup establishes
one session ID. Later hooks must use that ID or a verified resume of it.
For a brief with path policy, a clear can record a new session ID after the
hook checks current signed authority and restores applicable obligations.

Each launch has a separate attempt ID. The first opening hook that validates
the assignment records the session and reports the attempt ID. The trace and
Stop outbox use the same ID. The role standby
supervisor validates its separate signed role lease before it starts Claude
and reports its own authorized attempt. Role-lease prompts use the scoped
role commands. The ordinary turn hooks have no role-lease activation.

A new managed launch requires a CLI that writes a generation-bound claim
and a service that answers the signed linked-context and status reads. Keep
the prior installed version available for already active legacy sessions.
Explicit operator commands for status, recovery, and credential provisioning
retain their caller-specific checks. An explicit retry of a gated outbox
uses its original binding. Stop queues locally during an outage. Live
signed checks fence every send and replay. An exact signed receipt can
settle an acknowledged turn without sending it again.

The [assignment inventory test](../../qa/test_assignment_inventory.py) compares
ordinary and managed hook invocations in temporary fixtures. Each managed
hook pauses at its first binding read while the ordinary hook processes the
same event. The ordinary invocation denies project reads, writes, sockets
and subprocesses. Managed fixtures cover stale role, revision, workspace and
session, signed path policy and reset, offline Stop, and a predecessor blocked
during signed verification while its successor sends from a separate outbox. Run
`python3 -B qa/test_assignment_inventory.py`.

Antigravity callbacks must descend from the supervised CLI process and carry
its assigned conversation ID. A daemon callback outside that process tree
fails activation. Process identity uses `/bin/ps` or `/usr/bin/ps`. Start a
new launcher activation after `/clear` for a session without path policy.

## Task loop

| Key | Type | Procedure |
| --- | --- | --- |
| `loop/Phased coordinator approach` | Human decision | Assign roles and set phase capacity. Use `tix watch` to find changes. Request separate signed review and integration decisions. |
| `loop/Assign a child` | Adapter | Use `tixology handoff` to create the tix, assign it and grant access in one operation. |
| `loop/Work a lease` | Adapter | Use `ready` and `claim`, or use `claim-next`. Use `heartbeat` to renew the lease. Use the authorized `complete` path for closeout. |
| `loop/Suggest work after completion` | Adapter | Use `tix complete TICKET_ID --suggest-next` to show newly eligible work without a claim. |
| `loop/Defer a tix` | Adapter | Use `tix defer` to pause claims until a specified time. Use `tix undefer` to end the pause early. Give a reason for each change. |
| `loop/Explain dispatch eligibility` | Adapter | Use `tix ready --explain` or `tix blocked` for the queue. Use `tix why TICKET_ID` for one tix. |
| `loop/Inspect phase status` | Adapter | Use `tix phase status PHASE` to read the signed counts and slot limits. Check eligibility again at claim time. |
| `loop/Predetermined workflow` | Package | `predetermined-tree` describes known work and prerequisites. Use signed setup operations to assign the work and grant access. |
| `loop/Dynamic worker pool` | Package | `suggestion-pool` describes work that starts with a suggestion. Use `suggest` to send a proposal. Use a separate signed approval decision to accept it. |
| `loop/Continuous ontology review` | Human decision | Send an ontology edit proposal with `tix suggest`. Have an independent reviewer inspect the graph and evidence with `tix approvals show` and record a signed proposal decision. |
| `loop/What workers receive` | Adapter | Use `claim-next` to return the authorized intake and resume an eligible claim. Use `--wait` to wait for work. |
| `loop/End-of-turn updates and cleanup` | Adapter | Use the bound launcher and turn hooks to record progress. Use `tix credentials gc` to collect expired credentials. |
| `loop/Revise instructions during a claim` | Human decision | Use `revise` to propose a change. The claim holder reads the change with `revision` and accepts it with `ack`. |

Run this test after a change to the inventory or its entry points.

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test workflow_inventory
```
