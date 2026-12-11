# W2a lifecycle qualification

The reviewed working profiles bind a tix to an immutable workflow digest. A qualified preview host requires the exact staged package source, its signed qualification binding and an authorized pin. Project policy requires independent technical review and zero task approval gates. Suggestion approval is a separate decision.

## Author and inspect a workflow

The [predetermined tree](../../crates/workflow/packages/predetermined-tree.ttl) and [suggestion pool](../../crates/workflow/packages/suggestion-pool.ttl) provide example Turtle packages. Give a changed contract a new version. Specify reachable initial and terminal states, typed roles, evidence, guards and transitions. Keep human decisions signed. Declare handoff boundary fixtures on the transition they exercise. See the [package authoring reference](../../crates/workflow/README.md) and the [inventory of skills, hooks and workflow operations](../../crates/workflow/operating-inventory.md).

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --features workflow-role-preview --bin tix
crates/cli/target/debug/tix workflow validate crates/workflow/packages/predetermined-tree.ttl
crates/cli/target/debug/tix workflow validate crates/workflow/packages/suggestion-pool.ttl
```

Use the project and identity already authorized for the tix when running `tix workflow status TASK`. Read the pinned digest, state and revision, then the role, required evidence and route under `steps`. A reason under `steps[].unavailable` explains the blocked transition. Send that status and evidence to the authorized coordinator before trying a different operation. The scoped status is a read. The project checks role, grant lineage, prerequisites, current revision and lease generation when it receives a signed transition request.

## Reviewed lifecycle evidence

| Boundary | Local verification and source |
| --- | --- |
| Deterministic package selection | Equivalent Turtle produces the same digest. The closed grammar and pure selector test competing guards, dangling or unreachable states, explicit signed decisions and rejection of automatic cycles. The Rust and Lean implementations select from the same validated rules. The pinned Lean kernel replays the approval witness proof. [Typed selector](https://github.com/Epiphytic/tixology/pull/110), [Lean model](https://github.com/Epiphytic/tixology/pull/252), [Lean qualification](https://github.com/Epiphytic/tixology/pull/253) |
| Scoped phase intake, enrollment, ready, claim and start | The signed tests verify the accepted task’s immutable digest and current revision, exact effective role and epoch, blocked gates, duplicate and competing ordinals, and ready queue parity. [First event fixture](../../qa/workflow_lifecycle_first_event.py), [begin-build fixture](../../qa/workflow_build_dispatch_preview.py), [lease and workflow receipt storage](https://github.com/Epiphytic/tixology/pull/254) |
| Suggestion intake and the working lifecycle | An independent proposal approval records the follow-up and its provenance. A separate signed selection pins the exact suggestion profile. The selected reviewer and issuer-scoped builder record intake and enrollment. SQLite and workerd retain the original approval across schema 83→84 and continue through changed-head rework, fresh authorization and closeout. [Signed intake fixture](../../qa/workflow_staged_suggestion_selection_preview.py), [continuation fixture](../../qa/workflow_staged_suggestion_continuation.py), [reviewed PR](https://github.com/Epiphytic/tixology/pull/268), [merge `98b7ace2`](https://github.com/Epiphytic/tixology/commit/98b7ace230fca9f0b2f88ea7325fd1008619dfab) |
| Build, commit, independent reviews and rework | The signed role tests record exact artifact findings, returned next actions, independent review evidence, generation fencing, renewal, notified handoff and replacement artifact. [Working role fixture](../../qa/workflow_staged_working_roles.py), [ontology and technical hold fixtures](../../qa/workflow_review_holds.py) |
| Integration hold, rework and closeout | The predetermined working successor exercises acknowledgment, forced stop and automatic expiry on both hosts. Held open heads can claim a fresh lease. Verified existing merges can continue to closeout. A signed changed head requires rework and fresh independent authorization. The persisted schema 81→83 test retains older exact approval, claim, expiry, provider observation and resume receipts. [Integration hold fixture](../../qa/workflow_integrating_holds.py), [reviewed PR](https://github.com/Epiphytic/tixology/pull/267), [merge `80cf6ddc`](https://github.com/Epiphytic/tixology/commit/80cf6ddc14da7ea33c908e43fe74f32cc3854719) |

## Build-start evidence

[PR 117](https://github.com/Epiphytic/tixology/pull/117) merged as
`f186c12f0da6a2e341a6e79e8292deaddebf55de`. Its reviewed head was
`a3c2897353ec645fa11ca9c1ed3b1a82e3cfc6f4`. Signed W2a turn
2049 records local qualification on native SQLite and workerd. The
[build dispatch fixture](../../qa/workflow_build_dispatch_preview.py)
checks stale and competing ordinals, disconnect and restart, and exact
legacy receipt replay across schema 50 to 51. It also exercises the
feature-enabled CLI when given `--cli`.

To repeat the signed checks, use the fixture at the PR 117 merge. Build the
preview hosts at that revision and at its parent
`83c2795345ca8c93ffdbd4d08a1913cd9743b8b8`. The parent uses schema 50.
Set `SIGNER` to the disposable fixture signer and `DIGEST` to the
reviewed-build package digest. Set `CLI51` to the feature-enabled CLI at
the merge. Set `NATIVE50` and `NATIVE51` to the respective native service
binaries. Set `WORKER50` and `WORKER51` to the respective local workerd
configurations.

```sh
python3 qa/workflow_build_dispatch_preview.py native "$SIGNER" "$NATIVE51" "$DIGEST" \
  --cli "$CLI51" --legacy-start-host-config "$NATIVE50" --legacy-start-schema 50
python3 qa/workflow_build_dispatch_preview.py worker "$SIGNER" "$WORKER51" "$DIGEST" \
  --cli "$CLI51" --legacy-start-host-config "$WORKER50" --legacy-start-schema 50
```

Turn 2049 supplies the historical host results. The pure and graph checks
below were run for this evidence update.

Run the pure and graph checks from the repository root.

```sh
cargo test --locked --offline --manifest-path crates/workflow/Cargo.toml --features workflow-role-preview --test lifecycle_conformance
cargo test --locked --offline --manifest-path qa/Cargo.toml --test repository_ontology
```

## Verification across hosts

Use disposable native SQLite and local workerd state and the synthetic signer described by each fixture. Compare the same inputs and role decisions on both hosts. Compare typed state, allowed actions, queue membership, scope and receipt/evidence cardinality after mapping the server's newly generated timestamps and event IDs. For a restart or upgrade of one saved database, replaying the same authorized request must return the original receipt bytes. Preserve the original fixture inputs and exact runtime revision when comparing an upgrade. Do not export grant secrets, private keys or lease tokens in evidence.

```sh
cargo test --locked --manifest-path crates/workflow/Cargo.toml --features workflow-role-preview \
  --test workflow_package --test lifecycle_conformance --test lifecycle_suggestion_working_conformance \
  --test lifecycle_approval_enabled_conformance --test approval_gate_guard
cargo test --locked --manifest-path qa/Cargo.toml --test workflow_inventory --test repository_ontology
cargo test --locked --manifest-path qa/Cargo.toml --features workflow-transition-inventory --test workflow_transition_coverage
```

Build the native and workerd fixtures at the recorded revisions using `workflow-role-preview`, working roles, and the synthetic qualification from `qa/workflow_lifecycle_first_event.py`. The workerd configurations use prebuilt local shims. Set `NATIVE83` and `WORKER83` to the schema 83 pair built with the exact predetermined hold qualifier, and set `SIGNER` to the disposable fixture signer.

```sh
HELD_SOURCE=crates/workflow/tests/fixtures/predetermined-tree-lifecycle-working-hold-rework-preview.ttl
HELD_DIGEST=7ef1b8490f6726a445e257da7fef6a8d12f11d8fb7cea55eb57da4bc824b1805
python3 qa/workflow_integrating_holds.py --native-bin "$NATIVE83" --worker-config "$WORKER83" \
  --signer "$SIGNER" --schema 83 --successor-package "$HELD_SOURCE" \
  --successor-digest "$HELD_DIGEST" --through-rework --with-automatic
```

`TIXOLOGY_LIFECYCLE_HELD_SUCCESSOR` must equal `HELD_DIGEST` when those fixtures are compiled. It enables an exact preview candidate. Staging and pinning still require the signed scope and qualification binding.

Set `NATIVE84` and `WORKER84` to the corresponding schema 84 fixtures built with `TIXOLOGY_LIFECYCLE_SUGGESTION_SUCCESSOR=36253b37447c9227649a4e3e5aa09b6706da3dc0167cca03aa3e4c0606ec6e73`. Keep the predetermined qualifier when building a fixture that must serve that separate profile. To replay stored suggestion approvals and finish the signed lifecycle, run the same script on both hosts with their schema 83 predecessor configurations and schema 84 candidates.

```sh
python3 qa/workflow_staged_suggestion_continuation.py \
  --native-bin "$NATIVE83" --worker-config "$WORKER83" \
  --candidate-native-bin "$NATIVE84" --candidate-worker-config "$WORKER84" --automatic
```

### Optional task approval on schema 85

Build the preview pair with `TIXOLOGY_LIFECYCLE_TASK_APPROVAL_SUCCESSOR=df48a573935ff13a617407960f2a39fac13ddbdca62e0da957bfe7ec21be3e71`. Set `NATIVE85` and `WORKER85` to the resulting executable and local configuration. The optional profile requires independent task approval followed by separate provider authorization. Rejection starts a new review round even when the task revision stays the same. After a hold, the next integrator needs a fresh provider observation.

```sh
check_approval() {
  python3 qa/workflow_approval_enabled_lifecycle.py --native-bin "$NATIVE85" \
    --worker-config "$WORKER85" --signer "$SIGNER" --successor --schema 85 \
    --approval-designation-route /workflow/working-task-approval-authority --provider-approval "$@"
}
check_approval --decision approve --decision reject
check_approval --decision approve --provider-hold
```

Both hosts replayed 9 approval receipts, 13 rejection and rework receipts, and 14 hold and resume receipts byte for byte after restart. Each case also checked six signed projections. The [upgrade test](../../qa/test_working_task_approval_storage.py) uses the sealed schema 84 from [#268](https://github.com/Epiphytic/tixology/pull/268) (product revision `bd3a0191`). It preserves ungated replies and stored rows. The private draft `dad5ee61` lacks the sealed suggestion profile and is unsupported. Migration aborts for that incomplete schema.

Hosted activation belongs to W2b. General handoff fault injection belongs to W2c. The representative hosted trial and its queue and wake latency measures belong to W5. See the [workflow handoffs plan](../superpowers/plans/2026-12-05-workflow-handoffs.md) and [queue recovery plan](../superpowers/plans/2026-12-06-queue-recovery.md).
