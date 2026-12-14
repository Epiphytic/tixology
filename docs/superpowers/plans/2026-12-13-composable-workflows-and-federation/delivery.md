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

## Evidence interchange and human decisions

See the [evidence interchange implementation](../../../../crates/identity/README.md)
for the scoped Tix decision profile and the GitHub attestation adapter.

Consume provider outputs through maintained clients and verifiers. Reuse
Actions jobs, existing SonarQube quality gates and Trivy report pipelines.
Do not implement analyzers or rerun them to display their result. Pin the
producer, job attempt, configuration, source tree, build inputs and subject.
Verify provider provenance before reuse. Preserve the original signed bytes
and restricted report reference. A wrapper signature proves what the adapter
observed and cannot turn an unauthenticated report into provider testimony.

For E1 use an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
with the artifact SHA-256 in the subject. Use existing predicate types where
applicable. Version Tix decisions under `https://tixology.dev/attestations/decision/v1`.
The predicate carries the record above plus the exact action, grant,
operation ID, upstream receipt digest and intended environment. Preserve
upstream signatures and verify them under their own trust rules.

For Tix-issued receipts, propose a [DSSE](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md)
signer adapter using the existing Nostr identity through a scoped signing
interface. Use payload type `application/vnd.in-toto+json` and BIP-340 over
SHA-256 of the DSSE pre-authentication encoding. Verify the original payload
bytes with an independently authorized public key. Treat key IDs as hints.
This is a proposed Tix profile. Require cross-verifier test vectors before
admission. Never export keys or expose an arbitrary signing operation.

Use [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md) kind
27235 for the HTTP request. Keep durable consent in a separately signed
decision statement. Present the immutable action to the reviewer, including
the target, revision, head, digest, policy and expiry. Sign approve or reject
explicitly. Recheck current grants, separation of duties, freshness and
subject at execution. Persist one outcome per operation. A repeated identical
decision returns its receipt. Hold conflicting decisions for reconciliation.
Test with a scripted reviewer on loopback only, with a distinct proposer and
no live credentials or relay. Include refusal, tampering and revocation.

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

### Accept measurable improvement below a target

For existing projects, recommend **absolute or improvement** with mandatory
gates and limits on regressions in protected dimensions. For new projects,
recommend an absolute target until a comparable baseline exists. Configure
merge, release, deployment and optimization decisions independently. The
profiles above illustrate absolute targets.

Use the same scoring scale for the baseline and candidate. Compute the change
as the candidate score minus the baseline score. A gain from 5.0 to 5.5 is
0.5 points on a ten-point scale. Use exact values for comparisons.

| Mode | Condition for passing the score check |
| --- | --- |
| `absolute` | Meet or exceed the target. |
| `improvement` | Gain at least the configured positive number of points. |
| `non_regression` | Lose no more than the configured tolerance, which defaults to zero. |
| `absolute_or_improvement` | Meet the target or gain at least the required number of points. |
| `absolute_and_non_regression` | Meet the target and satisfy the non-regression rule. |
| `ratcheting` | Meet the last confirmed minimum. Advance it only after [sustained gains](optimization.md). |

Every mode must also meet the configured absolute floor and each protected
dimension's regression limit. A documentation gain cannot offset a prohibited
correctness loss. No score overrides a failed mandatory check or approval.

This example permits a gain of 0.2 points to qualify a PR below 8.0.

```yaml
quality:
  mode: absolute_or_improvement
  minimum_score: 8.0
  minimum_improvement: 0.2
  absolute_floor: 4.0
  baseline: target_branch
  scope: capability
  regression_limits:
    correctness: 0.0
```

Assume all required gates pass and correctness stays constant.

| Baseline | Candidate | Decision | Reason |
| --- | --- | --- | --- |
| 5.0 | 5.5 | Pass | The gain exceeds 0.2. |
| 7.5 | 7.6 | Fail | Neither threshold is met. |
| 7.5 | 7.7 | Pass | The gain equals 0.2. |
| 7.9 | 8.0 | Pass | The candidate meets the target. |
| 9.0 | 8.5 | Pass | The target is met. Use the combined non-regression mode to prevent this drop. |
| 3.0 | 3.5 | Fail | The candidate remains below the floor. |

For a PR, pin the target branch commit and evaluate the proposed merge result
against that commit. Select the repository, capability, module or changed code
as the scope. Use the same scope on both sides. For changed code, record how
old and new paths correspond. Compare the same provider version, configuration,
rubric, weights and units. Recompute both measurements if the base moves.
A new file has no implicit baseline of zero.

For variable measurements, pin the repetition count, aggregation rule and
uncertainty tolerance before the run. Route inconclusive comparisons to
review. If evidence cannot be compared, disable the improvement path. Allow
an absolute decision only if that path is configured and all required
comparisons, including protected dimensions, are available. Otherwise hold.
Record both revisions, scores, per-dimension changes, policy digest and the
rule that decided the result in the signed receipt.

### Evaluate verified evidence

Call `tixology_workflow::quality::evaluate` with the resolved policy, expected
and observed snapshots, and verified evidence. Use 100 score units for one
point on the ten-point scale. Resolve the stable reviewer principal and the
actual signing key before evaluation. One principal can contribute one vote
even after key rotation. Bind each input and its evidence to the expected
snapshot. For comparative scores, use the same base, scope, rubric, provider,
and measurement plan. A fallback and a primary measurement for the same
dimension have different sources. A protected dimension needs an exact
comparison even when it has zero scoring weight.

A documented required-gate failure rejects the candidate, including when a
different gate is missing. Missing, stale, or conflicting mandatory facts
hold the decision. Conflicting independent votes go to arbitration. A known
floor, protected regression, or score failure rejects the candidate. An
unavailable required comparison holds the decision. An absolute alternative
can pass only after its required gates and protected comparisons pass.
Ratcheting reads the confirmed minimum. The process in
[Track sustained gains](optimization.md#track-sustained-gains) controls updates
to that minimum.

The result records the policy digest, expected pins, evidence references,
exact scores and available per-dimension changes. Its versioned SHA-256 decision
digest also binds the observed pins, inputs and rule result. It uses sorted
gate and review records, fixed dimension order, and reduced fractions. Sign the
decision digest in a separate evidence step. The evaluator issues no authority.
Inputs above 32 reviews per snapshot, 61 configured required gates, or 64
supplied gate records return an input limit hold without a decision digest.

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

### Check a policy amendment

Resolve verified policy layers with `tixology_workflow::governance::resolve`.
Pass the layers in order, starting with the organization. A layer can pass
only the delegation it received. Its mandatory gates and score floor stay in
force for all lower layers. The result records the level and verified source
revision and checksum of each setting. Role, permission, provider, execution,
and upgrade settings refer to immutable rule artifacts by SHA-256.

Build a `Change` from the current policy, proposed policy, and exact governance
tix target. Its digest binds both policies, the activation time, the
repository patch if present, and the affected work pins. The semantic diff
shows the rule values, sources, delegation, and mandatory limits. A changed
setting in an existing layer requires a new source revision and checksum.

For a Tix edit, first check the repository and Tix base revision and checksum
against the last agreed source. Use `RepoPatch` to export a Git unified diff.
Review the old and proposed policy and the patch together. Check the revision
and actual file bytes again before applying it. A conflict requires a new
proposal from the accepted source. Export and application of the patch supply
no activation authority.

Build with the `governance-signatures` feature to verify E1 votes. The host
must authenticate the current target and proposer, active policy, grant scope,
stable principal, signing key, suspension, and revocations. Supply all recorded
votes for the exact change. The verifier uses ordinary governance grants in
the active policy for amendments and migrations. A signing key enrolled only
by the replacement cannot approve it. The verifier counts a principal once,
including during key rotation. The proposer cannot vote. The verifier rejects
a change with a verified dissent.
Bootstrap the first policy through separately authenticated repository
ownership. Keep bootstrap and ordinary approval separate.

A separately enrolled recovery quorum can replace a revoked ordinary key
for the same principal. The new key must be eligible for use. A recovery
operation cannot change a different rule. Use an ordinary amendment to
change a lost recovery key or the composition of a quorum. A migration
requires approval for the complete set of exact work pins. A stale pin stops
the whole migration.

Recheck current execution grants and revocations immediately before each
effect. For pending work, require the union of the pinned and current gates
and the higher score floor. For new work, use the current pin. The requirement
record shows the policy, level, revision and checksum for each effective gate
and the floor. A missing gate or breached floor identifies the controlling
policy. Bind a reviewed F1 decision digest to the exact work in authenticated
evidence. Supply the verified F1 inputs again at execution. The evaluator
recalculates the result before it checks the floor.

The library acts on caller-owned state only. Serialize production updates
with the policy and grant store. Check the exact accepted source and the
current evidence in that transaction. Preserve the returned receipt with its
verified vote digests and activation time. This library does not install a
live server route or publish a patch. The limits are four policy layers,
64 required gates per policy, 64 signing keys across the two quorums, 64
active grant and vote records per check, 128 affected work pins, and 64 KiB
per policy file in a patch.

## Execute external actions once

- **PR tix.** Track one PR with immutable revisions. For commit workflows,
  identify the repository and commit instead. Connect review and check
  receipts to each candidate. Recheck current head and branch protections
  before a conditional merge. Record the verified merge tree immediately.
- **Release tix.** Initiate deliberately at a completed phase. Derive notes
  from the previous stable tag. Review the labeled release PR. For Tixology,
  connect to [PR #349](https://github.com/Epiphytic/tixology/pull/349) via
  [manual preparation](../../../../.github/workflows/prepare-release.yml) and the
  labeled phase-release PR. Record the exact tested merge, qualification run, version,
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

### Conditional GitHub merge preview

Run `tix workflow integration merge TASK --attempt ATTEMPT --grant GRANT
--operation-key KEY --pr NUMBER --authorization-event EVENT --lease-generation
GENERATION --repo CHECKOUT --check` with the designated integrator. Review the
reported base, head, tree, merge method and protection digest. Use the same
arguments with `--protection-sha256 DIGEST` in place of `--check` to execute
or recover the operation. This command uses the existing reviewed-build
authorization, lease and integration receipt on supported preview pins.
The checkout supplies the existing reviewed Git objects.

The preview requires strict classic checks with at least one required check,
a required PR approval, admin enforcement, disabled force pushes and no
configured PR review bypass. It verifies that the active ruleset response
is readable and empty. A ruleset-only branch or supplementary ruleset holds.
The observed Tixology main ruleset requires a PR and zero approvals, and
classic protection is unavailable. This branch holds under the preview.

Before calling GitHub, the CLI saves the intent in the private
`tixology/github-merge` directory under `XDG_STATE_HOME` or
`~/.local/state`. Supervisors for a PR must use the same local state
directory. The lock and durable journal cover the immutable repository ID
and PR number, including concurrent operation keys. Keep this journal
through recovery. GitHub receives the exact reviewed head as the merge
condition. Its API exposes no equivalent condition for the base or branch
protection. The preview checks the exact base and pinned protection before
submission and holds a result with a different first parent or reviewed
tree. A hold after submission leaves any existing GitHub effect for review.
[GitHub merge API](https://docs.github.com/en/rest/pulls/pulls?apiVersion=2022-11-28#merge-a-pull-request)

After a confirmed GitHub HTTP 405 or 409, an integrator can review the same
candidate again and explicitly supply `--retry-rejected PREVIOUS_KEY` with a
fresh key. The command rechecks the exact open PR, unchanged base and
protection, and current authority before another call. The local journal
retains up to eight prior rejections. Any interrupted or ambiguous attempt
remains fenced. Reuse its key to read the existing GitHub effect and
recover the Tix receipt. The check requires the exact merge commit, ordered
parents, reviewed tree and ancestry on the pinned target. The signed Tix
route enforces its existing integration lease and current authorization
when recording a new receipt. An exact recorded receipt remains available
through the scoped receipt route. Recovery reads existing evidence without
starting a builder.

The offline [conditional merge fixture](../../../../qa/workflow_conditional_merge.py)
uses real local Git objects and signed requests against a disposable host.
It covers a lost CLI reply, a concurrent operation key, protection drift,
explicit retry after definite rejection, ambiguous provider failure and
conflicting readback.

### Phase release rehearsal

Use the existing [prepare workflow](../../../../.github/workflows/prepare-release.yml)
and the `phase-release` label. Check the generated notes against the previous
stable tag. Run qualification on the exact merge commit. Keep the run ID,
attempt, source tree and four binary attestations with the release evidence.

The [offline rehearsal](../../../../.github/scripts/test_phase.py) uses the
archived Git objects and public records for v1.36.0. It regenerates the notes
from v1.35.2. It checks the labeled PR and selects the exact squash merge.
PR #353 and its merge have the same tree. Run 49183392091, attempt 1, qualified
that merge. The fixture compares the four recorded attestation subjects and
their source commits with the recorded asset digests and tag.
[Release PR](https://github.com/Epiphytic/tixology/pull/353)
[Qualification run](https://github.com/Epiphytic/tixology/actions/runs/49183392091)
[Published release](https://github.com/Epiphytic/tixology/releases/tag/v1.36.0)

The [release workflow](../../../../.github/workflows/release.yml) serializes
publication for each merge SHA. Before upload, the [publisher](../../../../.github/scripts/publish.sh)
checks the tag target. It saves the four asset names, sizes and SHA-256 digests
in a hidden comment in the draft notes. The draft also identifies the release
PR and the original qualification run. Retries check the same release ID,
publisher, notes and digest list. They keep each existing matching upload and
send only missing binaries. The publisher checks the complete asset set
before publication and reads it again after publication.

After a transient failure, rerun the failed jobs for the original run.
Keep the original build artifacts. A change to any asset bytes holds the
release. A draft without a digest list also holds the release. A published
release from before this check can pass readback when the original notes,
tag and all four asset digests match. If the tag is temporarily unavailable,
wait for readback before continuing. If an asset has the `starter` state,
inspect it before clearing an incomplete placeholder. Preserve every
completed asset.

The [publication tests](../../../../.github/scripts/test_publish.py) use a
local provider fixture without credentials. They lose the reply after tag
creation, draft creation, upload and publication. They check one tag, one
draft, one publication and the same four asset IDs and digests.

### Disposable deployment rehearsal

Run `python3 -B qa/test_composable_deployment.py` to exercise the
[deployment rehearsal](../../../../qa/composable_deployment.py). It starts
a disposable HTTP target on a literal loopback address. The fixture signer
uses separate synthetic release and deployment identities. A verified
release decision gives no deployment permission.

The signed deployment approval identifies the artifact, operation,
environment and grant. Its upstream receipt digest binds the exact plan.
The plan identifies the target, executor, health checks, previous
generation and rollback artifact. The client verifies the decision and
records the intent before submission. The target also verifies the
decision and the submitted bytes. It checks the current target generation
and stores the applied result in one SQLite transaction.

Read back the exact operation receipt after a lost reply. Check the
active artifact digest and generation against the receipt. Read the
target's health response for that generation. If the target has changed
or its observation is unavailable, hold the operation. A retry can
reconcile an existing effect after approval expiry. The target refuses a
new effect without current authority.

An unhealthy deployment gives an operator hold. A rollback requires a
separate approval for the exact failed operation and the prior artifact.
The test loses both replies after the target commits. It verifies that
one deployment and one rollback changed the active generation. It checks
that rollback restored the prior bytes and healthy status.

This rehearsal uses disposable identities, artifacts and SQLite files.
It exercises no cloud executor and gives no live authority.

Model gate precedence, signature scope assumptions, revision changes,
budget bounds and replay in Lean. Compare the Rust decisions with the model.
Use independent host tests for identity checks, network failures and actual
provider behavior. State the proof boundary in each report.
