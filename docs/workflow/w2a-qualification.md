# W2a lifecycle qualification

This record applies to repository revision
`7471b324`. Use the
[queue recovery plan](../superpowers/plans/2026-12-06-queue-recovery.md)
for the required lifecycle. The staged working package requires a qualified
host, an exact staged source and an authorized explicit pin. General managed
activation remains unavailable. The project policy requires independent
technical review and has zero tix approval gates. Suggestion approval is a separate operation.

## Transition evidence

| Transition | Merged evidence | Qualification still open |
| --- | --- | --- |
| Design or scoped → enrollment | The signed first event checks the package pin, sequence, actor and revision. Application of this event advances the staged package. [PR 174](https://github.com/Epiphytic/tixology/pull/174) | Run both intake paths through the same complete signed host lifecycle. The suggestion-pool replay in [PR 129](https://github.com/Epiphytic/tixology/pull/129) qualifies a separate path. |
| Enrollment → ready | Signed enrollment and the legacy claim fence passed on native SQLite and local workerd, with fresh schema 56 and an upgrade from schema 55. [PR 178](https://github.com/Epiphytic/tixology/pull/178) | Include the enrollment handoff in the full restart test. |
| Ready → claimed → in progress | Staged claim, expiry, replacement and start passed on both hosts, with fresh schema 58 and an upgrade from schema 57. [PR 185](https://github.com/Epiphytic/tixology/pull/185) | Compare dispatch and claim timing with the other roles in the complete workload. |
| In progress → committed → ready for review | The staged working fixture checks exact artifact identity, separate dispatch and independent reviewer eligibility. It also checks atomic rollback on a notification failure. [PR 191](https://github.com/Epiphytic/tixology/pull/191) | Exercise a worker exit immediately before commit, after commit before reply, and after notification before claim on the staged package. |
| Ready for review → in review → ready to push or rework | Signed independent ontology and technical decisions, reviewer renewal, rejection and replacement enrollment have local two-host evidence. The rework test uses fresh schema 62 and an upgrade from schema 61. [PR 191](https://github.com/Epiphytic/tixology/pull/191), [PR 197](https://github.com/Epiphytic/tixology/pull/197) | Exercise role restart and response loss through acceptance and replacement. Continue a replacement artifact through integration and closeout. |
| Ready to push → integrating → done | The typed package selects integration and closeout. Existing integration and closeout fixtures provide evidence for earlier preview adapters. [PR 110](https://github.com/Epiphytic/tixology/pull/110), [integration fixture](../../qa/workflow_integration_preview.py), [closeout fixture](../../qa/workflow_closeout_preview.py) | Qualify signed integrator claim, wrong target, changed head, merge reconciliation and terminal closeout with the staged working pin on both hosts. Verify one closeout receipt after loss of the response. |
| Waiting for approval → configured successor | The project uses the zero-gate package. The pure selector tests both guard values. [Approval guard tests](../../crates/workflow/tests/approval_gate_guard.rs) | Exercise both gate settings through the signed staged adapters. Verify authorized approval, stale revision rejection, the return path and a single effect on replay. Compare with the gate disabled. |
| Active or queued → hold requested → on hold → resume | The typed selector covers hold resolution for builder, review and integration roles. The signed staged fixture checks expiry to an unconfirmed builder hold and records the trigger principal. [PR 135](https://github.com/Epiphytic/tixology/pull/135), [PR 191](https://github.com/Epiphytic/tixology/pull/191) | Verify explicit hold requests, slot retention until acknowledgment or expiry, checkpoint identity, forced-stop fencing and resume through a new role claim on both hosts. Verify that stale heartbeat and completion have no effect. The staged builder package test checks resume evidence, rejection of the prior generation and selection of a fresh builder claim. Signed resume, exact receipt replay and fencing still need two-host evidence. |

The package validator includes declared boundary fixtures in its digests.
The pure selector checks clock, sequence, role, revision, lease generation and
request identity. The declared submit fixture and the typed lifecycle tests
cover part of the required event matrix. See
[PR 88](https://github.com/Epiphytic/tixology/pull/88),
[PR 90](https://github.com/Epiphytic/tixology/pull/90) and
[PR 110](https://github.com/Epiphytic/tixology/pull/110).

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

## Evidence required for completion

Run the declared boundary fixtures through the package and its supported host
adapters. At each boundary, compare state, role, exact artifact revision, queue
membership and evidence and receipt counts. Include reconnect, duplicate
delivery, stale inputs, lease expiry and loss of the reply after commit.
For each applicable handoff, verify that state, receipt, lease disposition and
notification are committed together. Measure wake delay and queue recovery
during the same two-host workload. The evidence above qualifies individual
increments. The complete two-host execution and the hosted activation gate
remain open.
