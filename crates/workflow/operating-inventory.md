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
