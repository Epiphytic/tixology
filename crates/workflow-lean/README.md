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
