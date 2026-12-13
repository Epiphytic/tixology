# Package composition, governance and delivery

[Initiative plan](../2026-12-13-composable-workflows-and-federation.md) · Phases D to G · [Registries](registries.md)

## Resolve before activation

Compose development, independent review, quality gates, merge, release,
deployment and governance packages. A package can supply a workflow, policy,
provider, executor, host adapter, skill or verification fixture. Declare the
package identity, version, inputs, outputs, required capabilities, allowed
operations, evidence types, dependencies and supported engine versions.

1. Discover installed skills, plugins, CI workflows and project commands.
   Show the operator which requirements each can satisfy. Discovery grants
   no permission to invoke a tool.
2. Resolve exact compatible versions from approved sources. Reject cycles,
   missing inputs, ambiguous providers, unreachable required transitions,
   undeclared permissions and incompatible upgrades.
3. Compile the supported Turtle contracts. Produce a canonical lock containing
   package and provider origins, versions, SHA-256 digests, dependencies,
   policy priorities and the effective policy digest. The same inputs must
   produce identical bytes regardless of discovery order.
4. Check the contract against the installed engine and approved operations.
   Run declared boundary fixtures on the composition, including optional gates
   in both states. Bind qualification to the engine, harness and lock.
5. Activate an approved digest at the expected generation. Pin executions.
   Propose upgrades with a semantic diff and qualification report. Preserve
   the previous lock for rollback. Migrate live executions explicitly.

A workflow declares an operation. A scoped executor performs it. Reject
unregistered commands from imported packages. Reuse existing skills and
provider integrations through narrow adapters before implementing new ones.

## Provider contracts

Use four modes per provider. Disabled providers never run. Advisory results
are visible. Preferred providers require an explicit fallback when unavailable.
Required evidence blocks the transition until valid. A provider failure must
remain distinguishable from a negative finding and from missing data.

| Provider | Evidence to collect |
| --- | --- |
| Independent review skill | Decision, score out of ten, blocking findings, rationale and links on the PR |
| GitHub Actions | Repository, workflow identity, run attempt, checked revision and conclusion of each required job |
| SonarQube or configured equivalent | Quality gate decision, analysis reference and measured revision |
| Trivy or configured equivalent | Signed policy result and report reference for the exact artifact |
| Project tests, Lean and profiling | Commands, tool versions, result digests, baseline and regression decision |
| Human approval | Verified identity, exact action, artifact, policy, decision and expiry |

Give each provider a grant limited to the evidence type and tix it may update.
Sign a canonical record with the project, workflow and policy digests, ticket
revision, artifact event, repository, base and head, artifact SHA-256,
provider identity and version, decision, time, expiry and receipt reference.
Publish the permitted summary on the PR. Keep restricted reports scoped.
One signer cannot supply two independent votes by replaying evidence.

## Deterministic decision

Check the artifact, current grants, participation history and required gates
first. Reject stale, conflicting or missing mandatory evidence. Route conflicting
independent decisions to arbitration. Setup may recommend multiple models.
The repository owner decides whether to use them. A single-model installation
can use independent workers.

For a sample policy, store scores as integers from 0 to 1,000. Average the
accepted independent review scores using exact fractions. Give review,
maintainability, test quality and documentation weights of 50, 20, 20 and
10 percent. Reject invalid weights and missing scored inputs unless a declared
fallback supplies them. Compare the exact weighted sum before rounding for
display. Never silently redistribute a missing weight.

| Example profile | Required gates | Score and approval |
| --- | --- | --- |
| Merge | Current CI, required tests, independent review, no unresolved blockers and configured quality checks | At least 8/10. One independent reviewer. Optional human approval. |
| Phase release | Merge requirements plus reviewed notes, Lean, profiling and the full project suite | At least 9/10. Two independent reviewers. Recommend human approval. Check provenance before publication. |
| Deployment | Approved immutable artifact, target permission, health criteria and a rollback procedure | Set environment rules locally. Recommend verified human approval for production. |

For example, scores of 9, 8, 8 and 10 yield 8.7. With all required gates
satisfied, the merge passes and the example release fails. A failed required
test blocks both. Record the input digests, exact computation, rule failures
and final decision. A changed head invalidates the prior decision. Recheck
base-sensitive evidence after the target branch moves.

## Govern the rules

Resolve organization, project, workflow and artifact policy in that order.
A child can override only settings delegated by its parent. Reject conflicts
with mandatory limits. Show the effective rules and their source at setup.

Permit repository files and authorized Tixology edits. Use an agreed revision
and checksums to detect changes. Generate a reviewable repository patch for
server edits. Stop on conflicting edits. An edited file alone cannot activate
policy. Bootstrap the first trusted identity during explicit repository setup.

Use a governance tix for changes to roles, permissions, providers, gates,
execution rules, upgrades or governance itself. Record old and proposed
digests, a semantic diff, affected work, approvals and activation time.
The active policy authorizes its replacement. Recommend a verifiable human
decision or a dedicated governance identity. Allow project-defined quorums
and a separately designated recovery authority. Test key loss and revocation.

By default, recheck stricter gates before pending actions. Apply relaxed
rules to new work. Keep in-progress workflows pinned unless migrated.
Enforce current revocations and emergency suspensions at execution time.
Record the rule that determined the outcome.

## Execute external actions once

- **PR tix.** Track one PR with immutable revisions. For commit workflows,
  identify the repository and commit instead. Connect review and check
  receipts to each candidate. Recheck current head and branch protections
  before a conditional merge. Record the verified merge tree immediately.
- **Release tix.** Initiate deliberately at a completed phase. Derive notes
  from the previous stable tag. Review the labeled release PR. For Tixology,
  connect to [PR #349](https://github.com/Epiphytic/tixology/pull/349) after
  validation. Record the exact tested merge, qualification run, version,
  digests and attestations. Keep release authorization separate from
  permission to publish the built artifacts.
- **Deployment tix.** Bind the artifact digest, environment, project-defined
  executor, health checks, rollback target and approval. Record observed
  deployment state and health. Route failure to the authorized rollback or
  operator hold. A successful release creates no production permission.

Persist intent with a stable operation key before each external call. If a
reply is lost, inspect the provider before retrying. Record an existing
matching effect once. Hold conflicting or unverifiable results. Test a
successful merge followed by a crash during publication. Never restart the
builder to recover an integration receipt.

Model gate precedence, signature scope assumptions, revision changes,
budget bounds and replay in Lean. Compare the Rust decisions with the model.
Use independent host tests for identity checks, network failures and actual
provider behavior. State the proof boundary in each report.
