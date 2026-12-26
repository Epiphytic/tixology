# Lean workflow model

`workflow-lean` generates a Lean model from an executable workflow package in Turtle.
It uses the same validated `Package` as the Rust selector.
Use an executable package from [the workflow crate](../workflow/packages).
The repository documentation ontology is a separate graph.

## Generate and test

Install the [pinned Lean toolchain](lean/lean-toolchain) with elan.
Run this command from the repository root with a new output directory.

```sh
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml --bin workflow-lean -- \
  crates/workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl \
  /path/to/new-directory
```

The generator writes `Generated.lean` and `manifest.json`.
It accepts the preview grammar.
It rejects unknown guards, unknown evidence, and other schema errors through the workflow parser.

Run the local differential test.

```sh
cargo test --locked --manifest-path crates/workflow-lean/Cargo.toml
```

The test fails if Lean is missing or its version or source commit is incorrect.
Set `TIX_WORKFLOW_LEAN` to the absolute path to the pinned binary to run without elan.
The test builds the model and generated Lean files in temporary directories.
It compares the Rust and Lean outputs for the same workflow inputs.
The test removes these directories when it finishes.

## Output checksums

Equivalent valid Turtle graphs produce the same generated Lean and manifest bytes.
The output contains no input path, date, or raw Turtle checksum.
The manifest has these SHA-256 values.

| Field | Input |
| --- | --- |
| `package_digest` | Existing canonical workflow graph encoding, with its package digest domain prefix |
| `contract_digest` | Existing canonical workflow graph encoding without the workflow version, with its contract digest domain prefix |
| `ir_sha256` | Lean structure literal for `Generated.definition`, including leading spaces and excluding the following newline |
| `generated_lean_sha256` | All bytes of `Generated.lean` |
| `semantics_lean_sha256` | All bytes of the source file `lean/Workflow.lean` |

The manifest also records the grammar, workflow engine version, guard registry version, generator version, and Lean toolchain.
A version-only change preserves the contract digest and the IR checksum.
A workflow rule change changes the contract digest and the IR checksum.

## Scope of the model

The differential test checks that the Lean selector and the Rust selector select the same transition or give the same denial for the tested inputs.
The current tests cover both branches of a guarded event, lease boundaries, stale revision, clock regression, sequence overflow, and missing evidence.
The model uses these mappings.

| Rust input or operation | Lean representation |
| --- | --- |
| Validated package metadata and transition rows | `Package` and `Definition.transitions` in parser order |
| State, role, event, and event kind | Exact IRIs and the `EventKind` enum |
| Positive and negative guard masks | Named `Guard` lists and `guardValue` |
| Evidence and adapter operation | Names from the validated Rust registries. The selector tests required evidence membership. It does not run adapter operations. |
| Ordinary selection | `evaluate`, with freshness false and caller-supplied lease and revision facts |
| Typed event selection | `evaluateEvent`, with a lease check before rule selection and derived lease, revision, and freshness facts |
| Lease window and event order | Half-open interval, exact generation match, unsigned 64-bit clocks and sequences, and exact request-ID membership |
| Denials | Unavailable, event kind, guard, or evidence, in selector order after the typed lease check |

The host supplies authenticated actors, role and evidence checks, and workflow state.
It supplies server time in microseconds, the checkpoint count as the last sequence, and the greater of the intake time and checkpoint time as the last event time.
It scopes the accepted request IDs to the actor.
It also decides how to report a specific guard denial.
The model consumes these inputs and performs pure selection.
Signed SQLite and workerd tests cover host authorization, storage, and receipt replay.

## Qualify an approval-enabled package

Use the compiler from the pinned [Lean release archive](https://github.com/leanprover/lean4/releases/tag/v4.36.0).
Verify the archive SHA-256 before extraction.

| Platform | Archive | SHA-256 |
| --- | --- | --- |
| macOS arm64 | `lean-4.36.0-darwin_aarch64.tar.zst` | `49acada8749ad1343eff1224a3d2510ac61ed53363d37b5e738e8c587e7deabd` |
| macOS x86-64 | `lean-4.36.0-darwin.tar.zst` | `476f9dcf7bee6a070e39a6b15cab7ada48b0086bd91d6e61aa1a454d3da409ce` |
| Linux arm64 | `lean-4.36.0-linux_aarch64.tar.zst` | `35471998152191ef809418ce5bf61f8fc5f209e5e3be05b48bdc4949fdb3e726` |
| Linux x86-64 | `lean-4.36.0-linux.tar.zst` | `2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb` |

Point `--lean` to the absolute path of its `bin/lean` executable.
Keep the compiler, the bundled `leanchecker` and the release libraries together.
The command checks the compiler version and source commit.
The verified official release archive is the trust root. An installed compiler's version and commit strings alone do not verify its provenance.
The command hashes the installed `lib` tree as well as both executable files before and after every proof.
The tree includes the kernel's native shared libraries and all compiled Lean imports.
It rejects links that point outside this tree.
The operating system's libraries remain part of the trusted host.
It gives the tools a private build directory and a controlled environment.

Run the local package qualification.

```sh
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml --bin workflow-lean -- \
  qualify crates/workflow/tests/fixtures/predetermined-tree-lifecycle-approval-enabled-preview.ttl \
  /path/to/new-qualification --lean /path/to/lean-4.36.0/bin/lean
```

The command compiles the generated workflow, the approval model, and the package-specific proof with the pinned Lean kernel.
It checks the axiom reports for the four qualification theorems.
It then runs a fresh kernel replay with `leanchecker`.
A failed compiler check, proof or replay prevents publication of the output directory.
The successful result adds `qualification.json` to the two generator files.
It records SHA-256 values for the manifest, generated Lean, both models, proof, qualification harness, the Lean and leanchecker executables, and the installed Lean `lib` tree.
The manifest binds those results to the exact canonical package digest and its contract digest.
Equivalent Turtle serializations give the same result with the same executables.
Regenerate the result to use a different platform's release binaries.
A version change requires qualification again even when the contract digest is the same.

Use `verify-qualification` in place of `qualify` to verify an existing result against the package.
Supply the existing qualification directory and the same compiler path.
The command refuses absent or changed files and reruns the proof and kernel replay before success.
Use this command as the local proof check when preparing a package for install or update.

The proof checks the reviewed-build workflow profile using the complete generated transition list.
It includes conditional and automatic edges in the bypass analysis.
It checks that routes to ready-to-push carry a recorded decision.
Integration also requires that the recorded decision matches the current work and request.
A host can observe a head change while integrations are on hold.
A carried decision can then be stale, and the current-work check rejects its use.
The work identity binds the integration head, artifact, revision and epoch.
The approval model compares the approver with the requester, issuer, builder and reviewers.
It requires valid task-scoped authority at decision time.
The host supplies authenticated actor identities, active authority, durable state and head changes.
Checking that real integration operations enforce the modeled binding remains a separate host requirement.
This local command produces proof evidence for an operator and grants no admission, activation or project authority.

## Handoff pilot

The [handoff model](lean/Handoff.lean) consumes the same typed selector as the differential tests.
It adds one receipt slot for one workflow attempt and sequence.
The host must serialize operations on that slot.
The host must authenticate the actor and check the current scope before it returns a receipt.
It must bind the actor, request ID, package digest, attempt and evidence bytes to the request.
A changed payload with the same operation key must fail the host check.
The model has no database or remote artifact store.

| Property | Check |
| --- | --- |
| One successor | An occupied slot returns the original receipt or a denial for any later input. It cannot commit a second transition. |
| Replay | An exact request for an occupied slot returns the original receipt, even after lease expiry. A different event cannot replace the receipt. |
| Lease fence | A supplied generation must match the lease at the logical clock time. The upper time limit is exclusive. A supplied generation fails at expiry. |

The [example cases](lean/HandoffCases.lean) use one build step with a required artifact.
They test the issue time, expiry, stale revision, sequence overflow and changed request data.
Two different requests can each commit against the same empty snapshot.
This counterexample shows why the host needs one atomic transaction for selection and receipt storage.
The signed [recovery matrix](../../qa/workflow_handoff_recovery_matrix.py) tests contention on the real storage adapters.
The proof cannot certify those adapters, the availability of a patch or the remote merge.

Keep the receipt model separate from the approval qualification manifest.
Extend it when the typed selector or the receipt identity changes.
Keep the storage, signing and network failure tests on the two hosts.
This limits the extra model to the receipt slot and reuses the selector tests to detect drift.

## Verify quality rules

Use the same pinned toolchain as package qualification.

```sh
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml --bin workflow-lean -- \
  verify-quality --lean /path/to/lean-4.36.0/bin/lean
```

The command checks the proof objects and replays the quality theorems in
`leanchecker`. The theorems cover required gate precedence, conflicting review
precedence, protected regressions, and modes that need a comparison or permit
an absolute alternative. The differential test evaluates 336 Rust and Lean
vectors. It compares the rule and available exact candidate score across six
modes, including missing baselines, uncertain comparisons, and threshold
boundaries.

The Lean model accepts resolved gate and comparison facts. The Rust tests cover
the evidence pins, gate selection, reviewer identity, fallback sources, and
decision digest. The proof does not establish that an external provider or
reviewer supplied correct evidence.

## Graph safety

Run the finite-rule proof and shared graph vectors with the pinned compiler.

```sh
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml -- \
  verify-graph-safety --lean /absolute/path/to/bin/lean
```

See the [graph safety qualification](../../docs/workflow/graph-solvability.md#graph-safety-qualification)
for the proof scope, Rust oracle checks, and host fixtures.

## Verify ontology-to-code drift

`workflow-lean` checks alignment across the repository ontology
(`docs/ontology/`), central and plugin schemas (`schemas/`), plugin manifests
and skills (`plugins/`), hook manifests (`integrations/agent-turn/`), and Rust
registries.

Export the deterministic Lean IR snapshot without running Lean.

```sh
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml --bin workflow-lean -- \
  export-ontology-drift --repo . --out /path/to/new-directory
```

The command writes `GeneratedDrift.lean` and `drift-manifest.json`.
It contains no timestamps or host paths.
Run the full Lean 4.36.0 proof and kernel replay with the pinned compiler.

```sh
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml --bin workflow-lean -- \
  verify-ontology-drift --repo . --lean /absolute/path/to/bin/lean
```

Pass `--bundle /path/to/exported-dir` to verify that an exported bundle directory
contains only `GeneratedDrift.lean` and `drift-manifest.json` and that both match
the regenerated bundle byte-for-byte.

Add `--require-plugin-skills` to reject non-template plugins that do not declare
a present `SKILL.md`.
All twelve built-in plugins ship standardized `SKILL.md` files and pass
`--require-plugin-skills` and `--require-enabled-registered` with zero warnings.
Without `--require-plugin-skills`, undeclared plugin skills emit warnings in
phased-mode fixtures.
A declared `skill_path` whose file is missing always fails.
Add `--require-enabled-registered` to reject enabled plugin IDs in
`.tixology/config.toml` that are not registered under `plugins/`.

The frozen proof module [OntologyDriftProof.lean](lean/OntologyDriftProof.lean)
proves 10 theorems over [OntologyDrift.lean](lean/OntologyDrift.lean) and
replays them in `leanchecker --fresh`:

- `diagnoseEmptyIffCheckTrue`
- `missingDeclaredSkillFailsGate`
- `enforcedSkillPolicyRejectsMissingSkill`
- `phasedSkillPolicyPermitsUndeclaredSkill`
- `mismatchedConfigFieldFailsGate`
- `unregisteredHookEventFailsGate`
- `unregisteredPluginCapabilityFailsGate`
- `unregisteredLinkedCapabilitySymbolFailsGate`
- `schemaParityMismatchFailsGate`
- `stricterPolicyMonotone`

Pull request checks run the Rust drift IR tests without Lean on ARM64 via
`.github/workflows/phase-checks.yml` when Lean models, schemas, plugins,
ontologies, hooks, `.tixology/config.toml`, `config-core`, or `plugin-sdk`
change.
Main-branch CI runs the full `crates/workflow-lean` suite with the pinned Lean
compiler on the `lean` matrix job.

## Verify fleet role separation

Run the autonomous fleet role separation proofs and differential vectors with the pinned compiler.

```sh
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml --bin workflow-lean -- \
  verify-fleet-separation --lean /absolute/path/to/bin/lean
```

The command compiles [FleetSeparation.lean](lean/FleetSeparation.lean),
[FleetSeparationProof.lean](lean/FleetSeparationProof.lean), and the generated
`FleetSeparationCases` vectors, verifies that all 11 theorems use only the
allowed standard axioms, and replays both proof objects in `leanchecker --fresh`.
The theorems cover pairwise signer separation, non-self-approval,
non-self-closeout, post-accepted head-change blocking and invalidation routing
to Review-Fix (with optional `observedHead`), Review-Fix inability to
self-approve or close out, Release Agent allowlist and production-deploy denial,
Agent Doctor non-mutation of delivery tasks, and per-symptom Agent Doctor
classification (`externalOnlySymptomsNeverFileBug` and
`independentHarnessBugStillFilesAlongsideExternal`).
