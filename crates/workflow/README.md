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

See the [workflow operating inventory](operating-inventory.md) for the
package operations, agent-turn hooks, skills and task-loop procedures.

## Local package selection and updates

The CLI embeds the official catalog. The first `tix init` installs it into
the user's Tixology configuration directory. Interactive setup offers updates
from the installed CLI bundle. Inspect or change that consent with
`tix workflow catalog consent inspect|enable|revoke`. After opt-in, a successful
ordinary CLI command can install a bundled version whose contract matches the
approved version. Use `tix workflow catalog upgrade --preview` to see eligibility
and `tix workflow catalog install` to install the current bundle manually.

Validate custom Turtle with `tix workflow validate FILE`, then install it with
`tix workflow catalog add FILE`. Use a workflow IRI outside the official
Tixology namespaces. For an enrolled worktree, run
`tix workflow catalog select IRI VERSION` to record that version and digest
for the project. Outside an enrolled checkout, specify `--origin` and
`--project`. `tix workflow catalog selected` lists the local pins. Select an
earlier retained version to roll back a local pin. Export the exact selected
Turtle with `tix workflow catalog export IRI`. A local selection can supply an
admission artifact. Project activation still requires the scoped project
operation. For managed activation, pass the approved report file with
`tix workflow activate IRI --digest DIGEST --expected-generation GENERATION
--operation-key KEY --qualification-report FILE`. The CLI preserves the
report bytes for the server’s exact approval check.

## Adapter arguments

A signed transition can declare an allowlisted operation and the typed
inputs the caller supplies from the current task context.

```turtle
build:submit-transition w:operation w:submitArtifact ;
    w:argument w:taskId, w:workRevision .
```

`w:taskId` denotes the scoped task identifier. `w:workRevision` denotes the
unsigned current revision. Arguments require a registered operation on a
signed transition. Existing operation-only packages remain valid. The package
and contract digests include argument declarations. Package declarations
grant no executable permissions.

## Boundary fixture declarations

Use `w:boundaryFixture` on a transition to declare a handoff test.
Use the `https://tixology.dev/workflow/v1#` prefix for the fixture IRI.

| Fixture | Test condition |
| --- | --- |
| `handoffSuccess` | Complete the handoff. |
| `workerDeathBeforeCommit` | Stop the worker before the handoff commit. |
| `workerDeathAfterCommitBeforeReply` | Stop the worker after the commit and before the reply. |
| `workerDeathAfterNotificationBeforeClaim` | Stop the worker after notification and before the next claim. |
| `disconnectAndReplay` | Disconnect the client before replay. |
| `duplicateDelivery` | Deliver the same request again. |
| `staleRevision` | Send a request for an obsolete revision. |
| `expiredLease` | Send a request after the lease expires. |
| `approvalGateEnabled` | Run with the optional approval gate enabled. |
| `approvalGateDisabled` | Run with the optional approval gate disabled. |

Validation checks each fixture IRI. The package and contract digests include
the declarations. Use a new version when you add a declaration to a published
package. The test suite must run each declared fixture to verify the handoff.

## Lifecycle preview packages

Build the CLI with `workflow-role-preview` to validate these sources.

```sh
tix workflow validate crates/workflow/packages/predetermined-tree-lifecycle-preview.ttl
tix workflow validate crates/workflow/packages/suggestion-pool-lifecycle-preview.ttl
```

Each version `0.3.0-preview` source contains one complete lifecycle graph.
The predetermined tree starts with a phase review. The suggestion pool
starts with a suggestion decision. Each graph then includes worktree
enrollment, build, independent ontology and technical reviews, integration,
and terminal closeout. A hold can return work to the same role through a new
claim. A rejection routes work to rework enrollment.

The caller supplies the configured value of `w:approvalGateEnabled`.
The value is false by default. When the value is true, technical review
leads to a separate approval request. A signed approval permits integration.
A signed rejection leads to rework. Suggestion acceptance is a separate
decision.

Run the selector qualification with this command.

```sh
cargo test --locked --manifest-path crates/workflow/Cargo.toml --features workflow-role-preview --test lifecycle_conformance
```

These tests select the declared transitions with explicit revision, time,
lease and request inputs. They verify the full route to closeout with the
approval gate enabled and disabled. They also verify the route from
approval rejection through rework to closeout.

Managed admission requires a reserved project version and an approved
contract. These preview graphs have no approved contract. Live execution
stops at admission, before phase or suggestion intake. The selector tests
use evidence that the caller supplies. Host code must verify that evidence,
persist receipts and lease changes, and send notifications.

## Discover the development and review contracts

Build the CLI with `workflow-role-preview`. Run the discovery command offline.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --features workflow-role-preview --bin tix
crates/cli/target/debug/tix workflow catalog discover
```

The report describes two bundled preview contracts. It includes the workflow
IRI, version, package digest, contract digest and SHA-256 of each Turtle source.
`composition_digest` is the SHA-256 of the extracted contract object before
that field is added. The encoding uses compact JSON with sorted object keys
and the array order in the report. Use the `format_version` to identify the
report format. The command reads the bundled sources and writes JSON to
standard output. It leaves the local catalog and project selections intact.
It grants no authority, runs no provider and does no admission check.

| Part | Package version | Boundary |
| --- | --- | --- |
| Development | [Predetermined tree working preview](packages/predetermined-tree-lifecycle-working-preview.ttl) `0.5.0-preview` | The builder submits the artifact. A separate phase reviewer dispatches the committed artifact. |
| Independent review | [Suggestion pool lifecycle preview](packages/suggestion-pool-lifecycle-preview.ttl) `0.3.0-preview` | The ontology reviewer claims and approves the dispatched artifact. A separate technical reviewer claims and approves the same artifact. |

The `dispatched-artifact/v1` port connects the dispatch output to the
ontology claim input. Both declare the `ontology-ready` state and the
`committedArtifact` evidence type. Its coordinates identify the task,
workflow digest, work revision, attempt, artifact event and SHA-256,
base and head commits, and dispatch event. These fields identify existing
records. The port declaration does not copy receipts or change a task pin.
The discovery API requires an exact bundled source and engine version.
Port checks require the declared shape, state and evidence type to match.

Inspect `steps` for the exact transition IRIs, roles, conditions and fixtures.
Each step shows its required capability and the current host authority checks
that apply to it. The builder must have the current enrollment and lease.
Dispatch requires independent scoped approval. Each review requires its own
designated independent reviewer, grant and lease. Technical approval also
uses the prior ontology approval. The two technical outputs describe the
existing approval gate routes. They lead to `ready-to-push` or
`approval-request-ready` according to the project setting.

Report format version 1 defines these provider capability labels. Each label
names a requirement for an existing Tix adapter.

| Capability | Adapter action |
| --- | --- |
| `tix.workflow.artifact.submit` | Submit the artifact for the current build. |
| `tix.workflow.artifact.dispatch` | Dispatch the committed artifact for review. |
| `tix.workflow.review.ontology` | Claim the ontology review and record the decision. |
| `tix.workflow.review.technical` | Claim the technical review and record the decision. |

Run the selector and offline CLI tests from the repository root.

```sh
cargo test --locked --manifest-path crates/workflow/Cargo.toml --features workflow-role-preview --test composition_contract
cargo test --locked --manifest-path crates/cli/Cargo.toml --features workflow-role-preview --test workflow_catalog
```

The selector test uses explicit revision, clock, lease and request values. It
checks both approval gate settings, independent review, stale revisions,
expired leases and duplicate requests. This test supplies evidence to the
selector. See the [signed handoff recovery tests](../../docs/workflow/w2c-handoff-recovery.md)
for host receipt and recovery checks on registered profiles. A composed
package set needs separate qualification and project authorization.

## Resolve and verify a preview composition

Use the CLI built with `workflow-role-preview`. Write the example request to
an empty file. Review its package pins, input sources, provider requirements
and policy priorities.

```sh
tix workflow catalog resolve --template > composition.json
tix workflow catalog lock composition.json > composition.lock
tix workflow catalog verify composition.json composition.lock
```

`lock` and `resolve` are two names for the same command. Use one JSON request
file and, for `verify`, one lock file. Each file can contain up to 128 KiB.
The request names the exact engine and every selected package version. It
pins each package's origin, source SHA-256, package digest, contract digest
and composition digest. Connections declare which output supplies an input.
The only external input in this version is the development package's
`started-build/v1` port.

The request also pins each provider capability, version, source origin, path
and source SHA-256. A provider pin identifies one bundled adapter source file.
It gives no statement about the behavior of a deployed executable or its
transitive dependencies. The resolver compares provenance with the exact
bundled catalog and does not contact the source origin. The provider's
allowed actions and operations must match the selected package steps.
Report format 1 supports the `required` provider mode. A duplicate capability
is ambiguous even when the entries have different priorities.

The resolver rejects cycles, incompatible engines, missing or multiply bound
inputs, incompatible ports, missing providers and undeclared authority. It
checks transition reachability for the requested `approval_gate_enabled`
value. Review the selected output state in the lock. The lock and the
verification result both report `execution_authorized: false`. Verification
compares the exact lock bytes with a new resolution of the request. Use
external review and approval before any future installation or activation.

The lock uses compact UTF-8 JSON with sorted object keys and one final line
feed. Package entries follow dependency order. Independent packages sort by
IRI. Connections, external inputs and provider scope lists sort by their
fields. Set a provider's `priority` to an unsigned integer from 0 to
4,294,967,295. Lower numbers come first in the effective policy. Equal
priorities sort by capability label. A priority change changes both policy
and lock digests. It does not select a different provider or change which
transitions the package declares. Transition arrays retain their declared
semantic order.

| Digest | Bytes used for SHA-256 |
| --- | --- |
| `effective_policy_digest` | Canonical `effective_policy` JSON object. It includes the engine, gate setting, ordered provider pins and scopes, and selected transitions and operations. It excludes the enclosing lock fields. |
| `lock_digest` | Canonical lock JSON object with `lock_digest` omitted. It includes `effective_policy_digest` and excludes the final line feed. |

The lock includes the package source paths and port declarations. It has no
local configuration path, timestamp, account identity or lease data.

## Rehearse qualification, installation and rollback

Use a preview CLI and an offline composition request and lock. Run the
qualification in a disposable configuration directory. It does not need a
project connection or credentials.

```sh
rehearsal_config=$(mktemp -d)
XDG_CONFIG_HOME="$rehearsal_config" tix workflow catalog rehearse qualify \
  composition.json composition.lock > composition.qualification
XDG_CONFIG_HOME="$rehearsal_config" tix workflow catalog rehearse inspect
XDG_CONFIG_HOME="$rehearsal_config" tix workflow catalog rehearse install \
  composition.json composition.lock composition.qualification \
  --expected-lock-digest "$REVIEWED_LOCK_DIGEST" --expected-generation 0
XDG_CONFIG_HOME="$rehearsal_config" tix workflow catalog rehearse pin \
  example-run --expected-generation 1
```

Set `REVIEWED_LOCK_DIGEST` to the digest from the reviewed lock. Read the
current generation with `inspect` before each update. Use generation `0`
for an empty store. A stale generation prevents the update.

Qualification verifies the exact resolved lock and exercises its development
and independent review transitions with both approval gate settings. The
report records the package transition IRIs, their declared fixtures and the
handoff and output states. The selector uses explicit revision, clock,
lease, request and evidence inputs. It checks stale revisions, duplicate
requests, expired leases, missing evidence and reviewer independence as
applicable. The report binds the engine version, fixture harness version
and source SHA-256, lock digest, and SHA-256 of the exact lock bytes.

The fixtures exercise the deterministic selector with synthetic inputs.
Host receipt, authorization and recovery qualification use the separate
[signed handoff recovery suite](../../docs/workflow/w2c-handoff-recovery.md).
The rehearsal grants no authority and invokes no provider. It keeps project
selections and managed workflow pins intact.

Install recomputes qualification and compares both input files byte for byte.
It also checks the reviewed lock digest. A new lock advances the rehearsal
generation by one and retains the prior lock. Reinstall the active lock with
the same report at the current generation to repeat the operation without
advancing the generation. A rehearsal pin binds an execution ID to its lock
and generation. Adding the pin leaves the generation at its current value.
Later installs and rollbacks preserve the binding.

The store uses `tixology/workflow-rehearsal/state.json` in the configured
configuration directory. It keeps up to 32 locks and 1,024 execution pins
within its 16 MiB limit. It holds one write lock while it checks the generation
and replaces the snapshot. A writer interrupted before replacement leaves
the previous committed snapshot available. The next successful writer removes
abandoned regular files with the reserved `.state.stage-` prefix and an exact
12-character alphanumeric suffix.

After an interruption, run `inspect`. Check its generation and active digest
before you repeat the operation. If the new lock is active, use its current
generation to verify a repeat without change. To restore the previous lock,
run the rollback at the current generation. It advances that generation and
keeps the existing rehearsal pins.

```sh
XDG_CONFIG_HOME="$rehearsal_config" tix workflow catalog rehearse inspect
XDG_CONFIG_HOME="$rehearsal_config" tix workflow catalog rehearse rollback \
  --expected-generation 2
```

## Workflow catalog

Install the CLI's bundled workflow packages and inspect the installed metadata
without a project connection or credentials.

```sh
tix workflow catalog install
tix workflow catalog inspect
```

The catalog is stored in `tixology/workflow-catalog.json` under the user's
configuration directory. First setup with `tix init` or `tix init --global`
installs the bundled catalog if the file is absent. Later setup preserves the
installed versions. Run the explicit install command to add bundled versions
from a newer CLI. Installation verifies the package sources, retains
installed engine-compatible versions of known workflows, and adds missing
bundled versions in one atomic update. A repeated install leaves the file
intact when all bundled versions are already present. Inspect returns each
installed workflow's IRI, version, digest, engine, vocabulary and provenance
as JSON. An empty result indicates that the catalog has not been installed.

An installed version is immutable. A changed digest for the same bundled
workflow and version, an unsupported format or engine, or corrupt stored
metadata prevents installation. The catalog holds up to 32 versions and
16 MiB of serialized data. A local install creates catalog entries only.
Project activation and existing tix pins are governed by the server.

## Approve compatible updates

Interactive local `tix init` offers updates from the `Epiphytic/tixology`
inventory in the installed CLI. The prompt shows the workflows in that
inventory. The default answer is No. An explicit No or revoke saves the
disabled preference. An unattended run or end of input leaves the
preference unset if it was absent.

Use these commands offline.

```sh
tix workflow catalog consent inspect
tix workflow catalog consent enable
tix workflow catalog consent revoke
tix workflow catalog upgrade --preview
tix workflow catalog upgrade
```

Enable saves each bundled workflow's exact IRI, version, digest, engine,
and vocabulary in the user configuration directory. If the catalog lacks
the exact baseline package, review the bundle and use
`tix workflow catalog install` to install it. Upgrade adds a bundled version
only when its contract matches the installed consent baseline. A new
workflow IRI or a changed contract requires a new local approval. Review
the bundle before you install it and enable consent again.

Preview shows the baseline and candidate versions and digests, the contract
comparison, and the reason for each skipped candidate. Upgrade adds eligible
versions in one atomic catalog update. If the batch exceeds the catalog
capacity, the catalog retains its previous contents. Existing package
versions remain available for selection. Local updates preserve existing
selections and server pins. Project activation requires separate authority.

The attested release installer runs the compatible update after it installs
a verified CLI that supports it. It uses the configuration of the account
running setup. A catalog failure leaves the CLI installed and prints the
offline retry command.

## Select a version for a project

Choose an installed workflow version for one project and display its local
selections.

```sh
tix workflow catalog select https://tixology.dev/workflows/predetermined-tree 1.0.0
tix workflow catalog selected
```

In an enrolled Git checkout, both commands use its user-managed project
binding. An unenrolled linked worktree uses the primary repository's binding.
Outside an enrolled checkout, supply `--origin` and `--project`. The commands
use the same project scope for equivalent origins and refuse a target that
conflicts with an existing binding. Use the direct origin and project options
instead of a named site.

Selections are stored in `tixology/workflow-preferences.json` under the user's
configuration directory. Each preference records the project's canonical
origin and ID, workflow IRI, version, and digest. Each workflow can have a
selection in each project. Selecting a previous installed version restores
that local preference. Installing new versions preserves existing choices.
After losing a local package, reinstall it or choose an installed version of
the same workflow to restore its selection.
Project authority and existing tix pins are governed by the server.

## Admit a package to a project

Run this command with a project administrator identity.

```sh
tix workflow packages admit FILE
```

Use `-` to read Turtle from standard input. The CLI validates the UTF-8
source and calculates its canonical SHA-256 digest. The source limit is
128 KiB. The signed JSON request body has a separate 64 KiB limit. This
limit includes the digest, JSON syntax, and escapes for characters such as
line breaks and quotation marks. The CLI rejects an oversized body before
it sends the request.

Use a new version with a build suffix that starts with `+project.`.
For example, use `1.0.0+project.team.1`. The server checks the workflow IRI and the contract
against a built-in package. Only version changes qualify. An incompatible
contract requires a separately approved server adapter.

If the reply is lost, run the command again with the same package. A
canonical repeat by a current project administrator returns the first
admission receipt, including its `actor`, `event_id`, and `recorded_at`.
If the same workflow IRI and version already have a different digest,
use a new `+project.` version.

Admission records the package and leaves the current activation and
existing task pins in place. To use the package for new explicit pins,
run `tix workflow activate` with the workflow IRI, the digest from the
admission receipt, the expected generation, and a new operation key.

## Manage project workflow activations

Use a project administrator identity to list or change activations on a
server that supports this API. The server accepts built-in packages and
packages admitted to this project. The CLI uses the specified workflow IRI
and digest. Project activations and task pins use explicit server requests.

```sh
tix workflow activations
tix workflow activate https://tixology.dev/workflows/predetermined-tree \
  --digest a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c \
  --expected-generation 0 --operation-key enable-tree
tix workflow deactivate https://tixology.dev/workflows/predetermined-tree \
  --expected-generation 1 --operation-key disable-tree
```

Use generation `0` for a workflow with no activation record. For later
changes, use the current generation from `tix workflow activations`.
Each successful change increases the generation by one. The list shows
the current records, including deactivations, and identifies transitions
that have no server adapter. Activation makes a digest eligible for new
explicit pins.

Use a new operation key for each change. The server keeps keys for each
signer across all workflows in the project. If a reply is lost, repeat the
same command with the same signer and key. A replay returns the original
receipt. Run `tix workflow activations` to check the current record.
To restore a previous digest, activate it with the current generation and
a new operation key.

Deactivation blocks new explicit pins for that workflow. Existing pins stay
in effect. If a workflow has no activation record, a permitted caller can
still pin a supported built-in digest. Existing acceptance without a digest
continues to work on the legacy API.

The CLI uses the enrolled worktree identity unless you explicitly select a
different signer. A designated task-scoped approval grant can authorize
task acceptance. Listing or changing activations requires project
administrator authority.

## Author a package

Add a package to the local catalog after authoring it.

```sh
tix workflow catalog add team-workflow.ttl
```

Use `-` to read the source from standard input. The workflow IRI must be
outside the reserved `https://tixology.dev/workflows/` and
`https://tixology.dev/workflow/` namespaces. Inspect reports these packages
with local provenance. Repeating an import with the same canonical digest
preserves the existing entry. Use a new version when a change produces a new
digest. Older versions remain available in the local catalog.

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
different digest input. The contract digest uses the
`tixology-workflow-contract-v1` prefix and a zero byte. It uses the same
canonical lines with the workflow version triple removed.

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

## Phase intake in the runtime draft

The preproduction server can pin a built-in digest at first acceptance and
record an independent phase dependency review for the predetermined-tree
package. Use an identity with workflow approval authority for the task path.
Supply the digest explicitly when you accept the task.

```sh
tix workflow accept ID --digest SHA256
tix workflow status ID
```

The CLI sends the digest as `workflow_digest` on the signed
`POST /tasks/ID/accept` request. Use `--enrollment-issuer PRINCIPAL` when
you need to designate an issuer. A separate authorized reviewer can use
`tix workflow status` to inspect the pinned state, the current work revision,
and the available steps.

For the supported phase review step, submit the following fields to
`tix request POST /tasks/ID/workflow/events --json FILE`. Use the digest,
state, transition, and revision from the task's current response.

```json
{
  "idempotency_key": "approve-phase-dependencies",
  "workflow_digest": "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c",
  "transition": "https://tixology.dev/workflows/reviewed-build#accept-phase-transition",
  "expected_state": "https://tixology.dev/workflows/reviewed-build#phase-dependency-review",
  "expected_revision": 1
}
```

The server checks the signer's live workflow approval grant and independence
from the acceptor and assigned builder. Assign the builder before pinning. It checks the work revision and live
prerequisites, then saves the resulting state and receipt in one transaction.
An equivalent retry with the same operation key returns the receipt while its
signer retains review scope. Readers of the task can inspect receipt metadata. The evidence digest and
full grant and prerequisite snapshots stay in server storage. The review
snapshot allows up to 256 task and phase prerequisite entries combined.

The phase decision advances the package to enrollment. Managed work stays
out of the legacy builder queue. Use a disposable server for this development
runtime.

### Trusted enrollment on the development runtime

For either built-in workflow, the caller that pins a tix may designate an
enrollment issuer in the signed acceptance request using `enrollment_issuer`
with `workflow_digest`. The designation is immutable once set. The original
acceptor can supply a missing issuer on an existing open pin using the same
workflow digest.

The designated issuer uses signed `POST /tasks/provision` with
`workflow_enrollment` containing `task`, `digest`, and `revision`. The request
must set `nogrants: true` and include nondelegable read and claim grants rooted
at the tix path. It may include a write grant rooted at the same path. The
server checks that independent intake reviewed this revision, its prerequisites
are ready, and the provisioned identity matches any preassigned builder. The
issuer and builder must be distinct from the intake reviewer and outside its
delegation lineage. The issuer also needs delegation authority independent of
the builder for each grant in the provision. A replacement provision requires the previous scope to be
inactive. The
claim grant becomes evidence linked to this tix, package digest, and revision
in the provisioning transaction.

The builder proves possession of the provisioned key by signing
`POST /tasks/ID/workflow/events` for the `enroll-transition`, with the
`enrollment_grant_id` from provisioning. The server checks live delegated
authority, separation from the intake reviewer, and the same pin and
revision before atomically advancing to `artifact-ready`. Exact retries
return the recorded receipt while the applicable authority remains live, even
if a prerequisite later becomes stale.
The receipt exposes the state change and actor. The grant, lineage, and
proof remain private workflow evidence.

This evidence establishes project-scoped credential provisioning and
possession. Physical checkout state requires a separately trusted host
signal. The development runtime still fences managed tix from the legacy
ready, watch, and claim paths.

### Builder artifact handoff

For either built-in workflow, the enrolled builder signs
`POST /tasks/ID/workflow/events` with the full
`https://tixology.dev/workflows/reviewed-build#submit-transition` IRI, the
`artifact-ready` state IRI, the pinned workflow digest, the effective work
revision, an idempotency key, and the same `enrollment_grant_id` recorded at
enrollment. Include an `artifact` object with `base` and `head` Git commit
hashes, the lowercase `sha256` of the patch bytes, and the UTF-8 `patch`.
Generate the same byte representation that the reviewer CLI checks:

```sh
git --no-pager --no-replace-objects -c core.quotePath=true \
  -c diff.suppressBlankEmpty=false diff \
  --binary --full-index --no-ext-diff --no-textconv --no-color --src-prefix=a/ --dst-prefix=b/ \
  --diff-algorithm=myers --indent-heuristic --find-renames=50% --no-relative \
  -U3 --inter-hunk-context=0 -O/dev/null --submodule=short --ignore-submodules=none \
  BASE HEAD --
```

Use matching Git versions and patch-affecting repository settings for build and
review. For an earlier artifact with abbreviated index lines, the CLI also checks
the exact historical format. Its index abbreviations can vary by repository.
The patch limit is 32 KiB and the signed JSON envelope limit is 64 KiB,
including any JSON escaping.

The server hashes the supplied bytes and commits the immutable patch,
transition receipt, and `ontology-ready` state together. Sign a new request
with the same input and operation key to retrieve the original receipt while
the enrollment grant remains live. A changed request using that key
conflicts. If the grant is revoked before submission, the builder loses the
ability to advance. Recovery with a new builder requires a role reassignment
transition.

Readers with task read authority can discover the digest and other artifact
metadata at `GET /tasks/ID/workflow` and retrieve the bytes at
`GET /tasks/ID/workflow/artifacts/SHA256`. The server validates the byte
digest and records the builder's signed commit IDs.

### Approval of an exact artifact

Both built-in workflow digests support ontology approval followed by technical
approval. The immutable 1.0 packages name the technical step
`approve-tix-transition` and its state `tix-ready`. In these pins the second
approval is the required technical review. The optional tix-authorization
gate and integration adapter are unavailable. Status exposes the installed
`review_stage` as `ontology` or `technical`.

The project workflow root designates a live task APPROVE grant using
`POST /workflow/review-authority` with
`{"grant":"GRANT_ID","stage":"ontology"}` or
`{"grant":"GRANT_ID","stage":"technical"}`. Use a distinct grant for each
stage. Ordinary phase approval does not confer artifact review authority.
The server requires task read authority and the live designated review
grant on the task path. It checks the reviewer and grant ancestry against
the builder and enrollment issuer, and requires that the technical reviewer
be independent of the ontology reviewer and their approval lineage.

After inspecting the artifact and the Git objects in a trusted reviewer
repository, run the applicable approval command with the review findings:

```sh
tix workflow review TASK ontology --artifact PATCH_SHA256 --repo /path/to/repo \
  --operation-key ONTOLOGY_OPERATION --findings 'Ontology review findings'
tix workflow review TASK technical --artifact PATCH_SHA256 --repo /path/to/repo \
  --ontology-event ONTOLOGY_EVENT_ID --operation-key TECHNICAL_OPERATION \
  --findings 'Technical review findings'
```

Use `event_id` from the ontology approval receipt for the technical command.
The CLI retrieves the named artifact, checks the patch byte length and SHA-256,
requires both declared objects to be local Git commits, and byte-compares
the stored patch to the diff of those commits. Git replacement objects,
external diff, text conversion and lazy fetching are disabled. The command
uses a trusted local Git executable and repository without checking out,
applying, building, pushing or fetching the patch. Separate reviewer OS
custody protects the signer, executable and Git repository from the builder.

The CLI then signs the task URL, exact pin, state and effective work revision
with an attestation naming the artifact event, patch SHA-256, base, head and
findings. The technical attestation also names the ontology approval event.
The server accepts body-bound Nostr and JWT/OIDC DPoP review requests. It
authenticates the independent scoped reviewer and checks the attestation
against the stored artifact and prior approval. The reviewer is trusted
to use the CLI verification or independently perform the same Git check.
Neither host accesses a Git repository or treats findings as executable.
The workflow transaction records the decision and advances the pinned
state together. Status exposes the recorded attestation under
`artifact_reviews`. Repeating the same command and operation key with live
review authority returns the original receipt.

The 1.0 pins support one artifact and one approval per stage. A reviewer
with changes to request withholds approval. A changed work revision
blocks review of the original artifact. These pins remain at their current
state in either case. Rework needs a versioned package with a
review-to-rework transition, generation-scoped artifact and review receipts,
a new submission transition, and invalidation of all approvals on the
superseded artifact. Existing pins require an authorized migration before
entering that path. Integration-ready records completion of review only.

Run `python3 qa/workflow_artifact_recovery.py` from the repository root to
verify retrieval and review replay across abrupt host restarts on SQLite
and local workerd. Add `--patch-bytes 32768` to exercise the patch size limit.

The CLI upgrade fixture compares the original and successor pins before and
after a host restart. Build the two CLIs with different `TIX_RELEASE_VERSION`
values. Use a native binary and a prebuilt local Wrangler config with
`workflow-role-preview` enabled. The fixture project is
`workflow-cli-pin-upgrade`. For a managed Worker, leave this disposable
project outside the managed activation policy.

```sh
python3 -B qa/workflow_cli_pin_upgrade.py \
  --old-cli /path/to/old/tixology --new-cli /path/to/new/tixology \
  --native-bin /path/to/tixology-native --worker-config /path/to/wrangler.toml \
  --profile-launches 25
```

Either host can be exercised on its own. The optional profile times `pubkey`
with a 32-entry catalog before and after consent.
