# Workflow packages

Workflow packages describe finite states and routing rules in Turtle. For an
existing worktree, run the CLI directly against the source file:

```sh
tix workflow validate crates/workflow/packages/predetermined-tree.ttl
tix workflow validate crates/workflow/packages/suggestion-pool.ttl
```

Use `-` to read from standard input. Files use UTF-8 without a byte order mark. Success returns the workflow IRI, version,
initial state, and lowercase hexadecimal digest as JSON. This validation runs
locally. Existing project authorization and task commands continue to govern
live tix. Registering an operation name describes a step for an adapter.
It does not invoke that operation.

## Author a package

Use the vocabulary namespace `https://tixology.dev/workflow/v1#`. Give the
package and each resource an absolute IRI, with one declared type per resource.
The closed schema accepts these resource types:

| Type | Properties |
| --- | --- |
| `Workflow` | One `version` string, one `initial` state, one or more `terminal` states |
| `State`, `Role`, `SignedEvent`, `AutomaticEvent` | Type declaration only |
| `Transition` | Exactly one each of `from` and `to` state, `role`, and `event`. Optional `requireTrue`, `requireFalse`, `requireEvidence`, and one `operation` |

Provide exactly one workflow root. Use a version of 1–64 ASCII letters, digits,
dots, plus signs or hyphens, starting with a digit. A terminal state has no
outgoing transitions, and the initial state is nonterminal. Every declared
state must be reachable from the initial state and have a path to a terminal
state. Reachability is structural. The engine cannot predict when a host will
supply a true fact.

A transition's guards are a conjunction of registered Boolean facts
`phaseReady`, `currentRevision`, and `independentReviewer`. For a given
state, role, and event, two transitions can coexist if one requires a
fact true and the other requires that same fact false. Evidence lists are
checked after guard selection. Declare evidence with the registered
`artifact`, `phaseReview`, `ontologyReview`, `worktreeEnrollment`,
`tixReview`, or `integration` IRI. If no rule accepts the input, the
evaluator distinguishes an unavailable event, wrong event kind, failed guard,
or missing evidence.

Use a signed event for acceptance, rejection, and other discretionary
decisions. An automatic event still names its responsible role, can be
evaluated only as automatic, and cannot declare an adapter operation.
The validator rejects every cycle of automatic edges and requires disjoint
guards for all automatic rules from the same source state. For signed events, the
registered adapter operations are `submitArtifact`, `reviewPhaseDependencies`,
`reviewOntology`, `enrollWorktree`, `reviewTix`, `integrate`, and `closeout`.
Operation IRIs are fixed registry entries. Package fields cannot carry
commands, argument lists, or credentials. A caller must authenticate the event
origin and derive the role, facts, and evidence from trusted context.

The validator allows at most 128 KiB of source, 2,048 parsed triples and
256 KiB of expanded triple lines, counting duplicate statements against the
limits. The digest is SHA-256 over `tixology-workflow-turtle-v1` plus a zero
byte, followed by sorted unique UTF-8 lines `<subject> <predicate> object .\n`.
The restricted object is an IRI in angle brackets or a quoted version
string. Sorting uses lexical UTF-8 byte order. Statement order, prefix
aliases, Turtle whitespace and redundant statements within the limits
preserve the digest. Changing an IRI, a version, or a transition yields
different digest input.

## Existing workflow inventory

The two source packages use the same reviewed-build step IRIs so the
transition tests exercise the common steps through both intake paths. Their
acceptance paths start the build. Rejection and revision remain in the
existing reviewer workflow.

| Existing procedure | Package step or current owner |
| --- | --- |
| Predetermined assignment and dependency review | Predetermined tree starts at phase dependency review. The lead defines the dependencies and the authorized reviewer accepts the phase. |
| Dynamic suggestion and approval | Suggestion pool starts at independent suggestion review. Proposers still submit suggestions and reviewers decide explicitly. |
| `phase-dependency-review` skill and proposal listener | Phase and ontology review steps declare the evidence each reviewer supplies. The listener still inspects and reviews complete proposals. |
| `worktree-setup` skill and agent launch | Enrollment step records worktree evidence. Existing enrollment, signer, and process setup remain adapter responsibilities. |
| SessionStart intake hook and claim, resume and watch options | Existing CLI and host adapters keep polling, lease and session mechanics. Package evaluation selects a transition for a supplied state, role and event. |
| Stop, comment-delivery and trace hooks | Existing host adapters retain informational comments, checkout traces and cleanup. The closeout step uses explicit integration evidence. |
| Tix revision commands and review recovery | Revision acknowledgement, proposal recovery and reviewer independence remain server and authorized reviewer responsibilities. |
| Integration and closeout | Integration and closeout steps require evidence. An authorized integrator makes and verifies the repository change. |

The handoff conformance suite discovers the shipped Turtle files and requires a
named test path for each. The suite checks the version and digest of each
package. It checks both intake paths through terminal closeout. It also checks
role, event kind, guards, and evidence. Rejection events remain in the existing
reviewer workflow. The suite repeats an event with the same input state and
with the next state supplied by the caller.

```sh
cargo test --locked --manifest-path crates/workflow/Cargo.toml --test handoff_conformance
python3 qa/agent_turn.py -k death
```

The host tests run the production launcher and Stop hook against a controlled
CLI process. They check that host death retains the original binding without
starting a successor, that an interrupted delivery reuses the same payload, and
that an explicit retry skips an acknowledged delivery. The workflow evaluator
consumes caller-supplied state, facts, and evidence. Durable per-tix state,
lease-generation checks for package transitions, and server replay belong to
[W2c](../../docs/superpowers/plans/2026-12-05-workflow-handoffs.md#2c-persist-role-handoffs-and-evidence).
[Current task loop](../../docs/task-loop.md).
