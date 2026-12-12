# Preview and verify workflow reconciliation

Use the recovery preview to re-read a frozen inventory with the currently selected signing identity. The preview calls the normal signed workflow read endpoint. It persists observations and progress in a private local SQLite ledger. It leaves project state, leases and receipts untouched.

```sh
python3 deploy/workflow-reconcile.py \
  --origin "$ORIGIN" --project "$PROJECT" \
  --inventory "$INVENTORY" --run-id "$RUN_ID" \
  --inventory-sha256 "$INVENTORY_SHA256" --ledger "$LOCAL_LEDGER" --all
```

The raw recovery inventory is a list with each tix's `id`. Both the run ID and the SHA-256 of the exact file bytes are required. The optional `--evidence` file is a JSON list with `task`, `revision`, `workflow_digest`, `state`, and, when available, `sequence` and `required_event` for each exact frozen scope. Use evidence preserved at the original observation. Live status alone cannot establish that frozen scope. An alternative manifest contains `inventory_id` and `items` with those exact scope fields.

Each result records the expected and observed scope and identifies a matching signed workflow receipt when the receipt applies to that same revision and state. An absent or inaccessible tix is reported as unavailable. Missing pins, missing frozen scope, stale scope and missing evidence are separate outcomes. A matching result is a preview. The existing signed role routes still check the designated grant, current stage and revision, sequence, lease and exact proof before committing. A conflict remains in the responsible workflow stage.

A run without `--all` processes one bounded page. `--all` continues from the stored cursor to the end of the inventory. `--interval SECONDS` processes a page at startup and periodically until stopped. Use a different private ledger when the origin, project, signer, inventory or evidence changes. If an interruption happens before a local observation commits, the next invocation reads that item again.

## Verify a candidate merge

On a supported preview pin, the existing signed integration context can verify that a provider-reported merge reached the authorized ref.

```sh
tix workflow integration inspect "$TASK" --attempt "$ATTEMPT" \
  --grant "$INTEGRATOR_GRANT" --pr "$PR" \
  --authorization-event "$AUTHORIZATION" --repo "$LOCAL_OBJECTS"
```

For a two-parent merge, the verifier checks that the second parent is the authorized head, the common ancestor is the approved base, the reconstructed tree is the committed merge tree, and the merge is reachable from the provider's pinned target tip. When the first parent moved after review, reconstruction uses a disposable object database. A conflict or a missing object requires investigation. The preview reports a verified two-parent merge as incompatible with a pin that requires single-parent evidence. A dedicated, qualified writable adapter for the two-parent proof remains separate from those pins.

The historical read-only Git test verifies the exact objects for PRs [#34](https://github.com/Epiphytic/tixology/pull/34), [#35](https://github.com/Epiphytic/tixology/pull/35) and [#40](https://github.com/Epiphytic/tixology/pull/40). PR #34 advanced the target after review. PR #35 reached the target after #34 as a stacked merge. The three historical patches exceed the current 64 KiB signed request limit before JSON escaping. The signed SQLite and workerd fixtures use smaller disposable analogues. They verify restart after builder handoff, an offline merge on the fixture target, original integration and closeout receipt recovery, and exact covered-by settlement. The covered-by fixture also tests partial requirements, cycles, stale revisions and scoped completion after restart.

The frozen recovery inventory `f70669b79a54c453ac324ade76254f2d` has SHA-256 `72b09629ecb7fe8222fcf9184039731997f6c3a8f29b77cad7fa04f9b558b5b7`. Two signed preview passes each read all 136 tix and reported them unpinned. The first pass wrote 136 local observations. The second changed zero observations. No live project rows changed.
