# Transfer one native builder slot

The existing guardian runs outside the repository. Keep it responsible for
current claims, retained work, archives and pending deliveries. This procedure
uses a new, independent slot with no previous claim. It requires a host
integration for the [Rust transfer API](../../crates/agent-pool/README.md),
a trusted inventory reader and an independent ownership authority. The
repository includes a disposable qualification of that integration. No
production slot has changed owners as part of that qualification.

## Read the inventory

```sh
pool="$HOME/.local/state/tixology/native-pool"
python3 -B integrations/native-pool/migration_inventory.py "$pool"
```

Each row reports local evidence. A PID file or claim marker can be stale.
A count of zero matching provisioning grants can mean the current key has
a different source. A null field means the evidence could not be verified.
Leave those slots with the guardian. The tool refuses to open an outbox
when its enrollment does not match the Git directory or it has SQLite
sidecars. It never replays an outbox. The evidence hash identifies this
summary only. The authority must validate fresh, signed evidence separately.

On 2026-12-18 the dev inventory found five roster slots with active markers,
retained bindings and guardian checkpoints. In slot order the binding counts
were 25, 36, 22, 7 and 4. Slot 2 also had a coordinator reservation. The
sixth slot was outside the roster. None had a verified migration anchor
and settled outbox. Keep all six out of a live canary.

Read the Tix records for these gates before selecting a host.

- `pool-slot1-qa196-reassignment-retained-62829970` and
  `pool-slot3-activity-outbox-reattachment-c64474de` track conflicting generations
  and historical activity.
- `pool-slot2-detached-release-checkpoint-69109bc0` and
  `pool-slot5-retained-phase2-custody-c56f2709` retain checkpoint and claim custody.
- `native-pool-credential-safe-plugin-cutover`, `dashboard-command-history-qualification`
  and `b2-codex-startup-receipt-missing` cover enrollment, receipts and recovery.

## Stage and compare

1. Stage the pinned launcher and guardian changes outside the pool.
   Supply an unused directory. The command verifies both source hashes,
   compiles the transformed text and writes three files for review.
   Keep the original sources and permissions for rollback.
   `python3 -B integrations/native-pool/migration_stage.py "$pool" "$stage"`
2. Stop all dispatchers and check every process group and existing lock.
   Do not stop a claim keeper to make a slot look idle. Verify the launcher
   and guardian resolve canonical absolute paths. Under maintenance control,
   install the reviewed sources together. Keep the helper on the trusted
   runtime import path. Install no partial set. Check the original file
   hashes again before replacement.
3. The independent authority must publish a private, atomic,
   rollback-protected view of each current anchor in
   `scheduler-anchors/slot-N.json`. Use mode 0700 for the directory and 0600
   for each file. Only the authority may advance it. Missing or stale state
   must block dispatch. Never initialize an existing slot from local files
   after loss of the authority. Keep the guardian stopped during transfer.
4. Compare the explicitly approved roster number using
   `migration_inventory.py "$pool" --shadow N` and the host's read-only
   `Slot::owner`. Neither operation calls a claim broker. Confirm with signed
   readback of the selected key, current grants, claim owner and generation,
   terminal receipts and all delivery queues. Require an empty private
   archive, clean checkout and no outstanding handoff. Bind that evidence
   to the signed transfer. A local summary alone cannot authorize pickup.
5. Follow the transfer API procedure. Hold the guardian lock before the slot
   launch lock. A managed takeover must use a dedicated one-slot pool.
   Verify one exact claim after restart. Block all subsequent slots until
   the canary has completed, all deliveries have settled and rollback has
   succeeded. Repeat admission for each independently verified idle slot.

## Roll back

- Stop new work. Preserve both locks, signed records and external anchors.
- Reconcile any interrupted transfer against the external authority. If
  the authority committed, finish publication through reconciliation. If it
  did not commit, retry only the identical signed transfer before expiry
  (at most 60 seconds). An expired, uncommitted stage requires independent
  custody recovery. There is no automatic reset. Keep both paths on hold. Never remove a marker by hand.
- Reconcile claims on their original operation IDs. Verify signed settlement,
  revocation and cleanup. Drain and scale to zero before signing a return.
- Check that the new guardian receipt matches the authoritative epoch and
  digest. Test guardian admission and refusal of managed pickup. Restore old
  sources only after every slot is back with the guardian and all dispatchers
  have stopped. Restore the recorded modes. Retain the authority history.

## Repeat the disposable canary

```sh
python3 -B qa/test_scheduler_guard.py
TIX_MS06_PYTHON_GUARD="$PWD/integrations/native-pool/scheduler_guard.py" \
  cargo test --locked --manifest-path crates/agent-pool/Cargo.toml --test migration
```

The Python test examines six synthetic directories and verifies unchanged
bytes. A separate Rust fixture uses slot 4, a real launch lock, a child
process and a synthetic broker. It reopens held custody after the child
exits, refuses rollback until settlement and tests the same Python gate.
The fixture grants no access to a dev account.
