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
| `skill/code-search` | Adapter | Use Semble by default. Only use local code search on explicit request in a trusted, bound checkout with opt-in edit hooks and passing search receipts. |
| `skill/phase-dependency-review` | Human decision | Review phase prerequisites and record the decision for `reviewPhaseDependencies`. Route separate ontology decisions to the independent reviewer. |
| `skill/worktree-setup` | Adapter | Use the authorized enrollment command to configure the worktree for `enrollWorktree`. |

## Hooks

[Codex and Claude Code](../../integrations/agent-turn/hooks/hooks.json) use the
same six command declarations. The `hook/claude/` inventory keys apply to both
hosts. [Antigravity](../../integrations/agent-turn/hooks.json) uses the three
`hook/native/` declarations. Its event payload and context output have different
fields. These manifests ship in agent-turn 0.15.0.

| Key | Type | Procedure |
| --- | --- | --- |
| `hook/native/PreInvocation/turn-update.py comments` | Adapter | Read later tix comments for the bound claim. |
| `hook/native/SessionStart/intake-hook.py` | Adapter | Load the bound tix context. |
| `hook/native/Stop/turn-update.py stop` | Adapter | Record the turn outcome for the bound claim. |
| `hook/claude/PostToolUse/turn-update.py comments` | Adapter | Read later tix comments for the bound claim. |
| `hook/claude/SessionStart/intake-hook.py` | Adapter | Load the bound tix context. |
| `hook/claude/SessionStart/trace-hook.py` | Adapter | Record the start of the session when trace collection is enabled. |
| `hook/claude/Stop/turn-update.py stop` | Adapter | Record the turn outcome for the bound claim. |
| `hook/claude/SubagentStart/trace-hook.py` | Adapter | Record the start of a subagent when trace collection is enabled. |
| `hook/claude/UserPromptSubmit/trace-hook.py` | Adapter | Record prompt activity when trace collection is enabled. |

### Assignment entry points

| Entry point | Ordinary launch | Managed or explicit invocation |
| --- | --- | --- |
| Direct host startup | The installed hooks return empty output objects when the launch selectors are absent. | The supervisor supplies the binding, intake and optional trace selectors to the host process. |
| agent-launch.py | An explicit call to this wrapper can select a workspace identity and open a signing session before there is a binding. | An attached launch can load signed intake for an existing claim. Loop mode starts the supervisor and delegates the assigned launch. |
| worker_loop.py | The launcher imports this module. It is a supervisor entry, outside the host hook path. | The loop waits for a claim, builds its bound context, starts a host and verifies the result. |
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
checks Codex hook trust in a cutover installation. It has the same six hooks.

### Host versions and reset surfaces

The versions below identify the executables available at this inventory snapshot.
The fixture runs the plugin commands with synthetic events. Native hook
delivery, model behavior and reset acknowledgment require live qualification.

| Host | Local version | Current surface | Qualification gap |
| --- | --- | --- | --- |
| Codex | 0.177.1 | Shared manifest. Intake returns startup context and records a session receipt. The launcher verifies native hook trust for managed execution. | Verify a fresh thread and the reset acknowledgment before the next assignment. |
| Claude Code | 2.1.332 | Shared manifest. The launcher writes an appended prompt file. The SessionStart hook records a receipt and Stop delivers the outcome. | The plugin ships no in-session compact or clear mod. Qualify a worker-only control when needed. |
| Antigravity | 1.5.29 | Native manifest. Fully idle Stop reads the transcript for the current user step. PreInvocation can inject a comment notice. | Trace hooks and reset acknowledgment are absent from this manifest. Qualify stop and continuation separately. |
| OpenCode | 2.4.6 | No adapter, hook declaration or mod in this plugin. | Add a worker adapter. Verify compaction completes before the next prompt. |

### A2 activation and generation gaps

- The intake hook uses the intake host and context selectors. The trace hook
  uses the trace host and project selectors. Stop and comment polling use the
  binding path. These paths have different checks before project access.
- A legacy binding path alone makes comment polling inspect project metadata.
  Stop can reach transcript, signer and outbox state with the legacy binding.
  A2 must check supervised assignment authority before these effects.
- An explicit launcher can probe the workspace identity without an assignment.
  Keep authorized supervisor admission and provisioning separate from host
  hooks. Gate assigned host actions on project, workflow digest, role, signer,
  ticket, revision, generation, session and workspace before they access
  project state. Report invalid claims to the supervisor. Test an earlier
  generation against its successor before recording an authorized attempt ID.

The [assignment inventory test](../../qa/test_assignment_inventory.py) compares
ordinary and managed hook invocations in temporary fixtures. Each managed
hook pauses at its first binding read while the ordinary hook processes the
same event. The ordinary invocation denies project file reads and metadata
checks, database opens,
prompt and trace writes, sockets and subprocess calls. Positive controls
exercise the denies. The managed invocation uses synthetic intake and a fake
Tix transport to record trace, comment and Stop calls. Separate tests record
the existing legacy binding and launcher gaps. Run `python3 -B qa/test_assignment_inventory.py`.

## Task loop

| Key | Type | Procedure |
| --- | --- | --- |
| `loop/Phased coordinator approach` | Human decision | Assign roles and set phase capacity. Use `tix watch` to find changes. Request separate signed review and integration decisions. |
| `loop/Assign a child` | Adapter | Use `tixology handoff` to create the tix, assign it and grant access in one operation. |
| `loop/Work a lease` | Adapter | Use `ready` and `claim`, or use `claim-next`. Use `heartbeat` to renew the lease. Use the authorized `complete` path for closeout. |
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
