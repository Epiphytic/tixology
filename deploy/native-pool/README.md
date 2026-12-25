# Native pool tix reviewer

The reviewer reads pending proposals with its scoped signer. The local monitor enrollment permits assessment of proposals for tix under `/task/native-build-pool/`. The reviewer checks the target path and version again before approval. The service checks the reviewer's current approval grant.

## Phase setup

Use the public key of the monitor designated by the coordinator. Register
that monitor with the approved dev grants.

Set `REVIEW_ROOT` to the configured native pool reviewer directory. This
directory must contain the existing `repository-proposer` file with the
repository proposer's 64-digit lowercase hexadecimal public key. Set
`LISTENER_SOURCE` to the approved reviewer listener file. Set
`MONITOR_PUBLIC_KEY` to the designated monitor's public key. Run the setup
command as the owner of the reviewer directory.

```sh
tix pool custody setup-phase "$REVIEW_ROOT" "$LISTENER_SOURCE" "$MONITOR_PUBLIC_KEY"
```

Setup checks the `repository-proposer` file before it changes any files.
Setup applies the intake patch to the listener. It adds a scoped entry for the
monitor public key to `tix/approved-external-proposers.json`. Use
`tix pool custody enroll-monitor` for standalone enrollment. It puts the
patched file at `$REVIEW_ROOT/listener.py` after enrollment. You can run the
same setup command again. Use the existing reviewer launcher after setup.

Run the first-install test with a copy of the operational listener. The test
starts the installed listener with a stop file in the test directory. This
checks startup without a signed approvals watch.

```sh
NATIVE_POOL_LISTENER_SOURCE="$LISTENER_SOURCE" python3 qa/test_native_pool_phase_setup.py
```

## Verify the listener patch

Use a copy of the operational `listener.py`. Set `CHECK_DIR` to the directory that contains the copy. Run the commands from the repository root.

```sh
patch -d "$CHECK_DIR" -p1 < deploy/native-pool/reviewer-intake.patch
NATIVE_POOL_LISTENER="$CHECK_DIR/listener.py" python3 qa/test_native_pool_listener.py
```

After the coordinator approves the rollout, run the dev canary with the designated independent tix reviewer. Use a coordinator-approved pending pool proposal for the canary. Record the exact proposal ID, target version, initial deferral and new assessment on the tix. Use a signed proposal read to verify any settled outcome.

## Install the five-slot builder roster

Run these steps as the native pool coordinator after independent review.
Keep the current phase configuration and task grants.
Wait for the coordinator's signed activation record for the guardian
reservation change before the live upgrade.

1. Verify the provisioning receipts for slots 4 and 5. Each slot needs its own
   linked Git worktree, signer pointer, credential keeper, and five
   non-delegable worker grants. Keep the original provisioning operation and
   signer when you retry a provisioning request. Reconcile an uncertain write
   with a signed receipt before you retry it.
2. Stage the approved `plugin-runtime.json` and
   `detached-review-runtime.json` in each new slot. Use a different private
   checkpoint archive for each slot. Keep each slot's own credential runtime.
   The installer uses the staged `identity-five.json` and
   `provision-five.json` in each new slot.
3. Record the current supervisor PIDs and signed claim generations for
   slots 1 through 3. Stop the guardian, monitor, sentry, implementation
   reviewer, and project routing listener. Keep the worker supervisors and
   credential keepers running.
4. Set `POOL_ROOT` to the absolute path of the native pool. Run the installer
   from the reviewed checkout.

   ```sh
   python3 deploy/native-pool/install-builder-roster.py "$POOL_ROOT"
   ```

5. If the installation stops before completion, run the same command again.
   Keep `.builder-roster-transaction`. It contains the original and prepared
   sources. The installer rejects changes that differ from both saved copies.
6. Before you restart the guardian, run the supported signing preflight for
   each new slot. Use the stock broker command below for the staged dev
   identities. If a slot has an approved `guardian-runtime.json`, use its
   binary and credential state for the preflight.

   ```sh
   TIX_BIN="$(command -v tix)"
   for number in 4 5; do
     slot="$POOL_ROOT/slot-$number"
     (
       cd "$slot/work" &&
       "$TIX_BIN" --origin https://tix.dev.epiphytic.org --project tixology \
         --identity-file "$slot/identity-five.json" session run --no-prompt -- \
         python3 "$POOL_ROOT/launch.py" "$number" --preflight-only
     ) || exit
   done
   ```

7. Check that `builder_capacity` in the hourly verifier configuration is 5.
   Use the hourly verifier's configuration lock for a change to that field.
   Restart the stopped processes. Verify that slots 1 through 3 retained their
   supervisor PIDs and active claim generations. Verify that slots 4 and 5
   each have one supervisor and a supported signed claim wait. For each
   admitted claim, match the local binding to the signed claimant, path and
   generation. Record the signed results on the tix.

To restore the three-slot roster, stop the guardian. Let slots 4 and 5 finish
their current work. Verify signed settlement and stop their supervisors.
Stop the monitor, sentry, implementation reviewer, and routing listener.
Run the restore command.

```sh
python3 deploy/native-pool/install-builder-roster.py "$POOL_ROOT" --restore
```

Set the hourly verifier's `builder_capacity` to 3 with its configuration lock.
Restart the stopped processes for the three-slot roster. The restore keeps
the worktrees, signer pointers, binding records, and checkpoint archives.
Run the install command again to restore the five-slot roster.

To test the installer, extract the approved source-only pool archive to a
temporary directory. Set `NATIVE_POOL_ROSTER_SOURCE` to that directory.

```sh
python3 qa/test_native_pool_builder_roster.py
python3 qa/test_native_pool_routing.py
python3 qa/test_native_pool_slot_capacity.py
```

Roster upgrades and rollback publish only the declared operator files. A backup left by a prior patch tool (for example, `guardian.py.orig`) is preserved. Inspect its provenance before removing it separately.

## Upgrade the worker plugin

Follow the [native pool plugin cutover procedure](plugin-cutover.md) to
install the operator patch and switch one enrolled worker at a time.

## Stage the held provider repair

### Stage an alias while Slot 5 is active

Use the alias for one independently approved reassignment to an isolated slot.
Use the approved plugin in the destination slot's private `held-codex-home`.
Keep the destination's existing detached archive authorization.
The alias reads the Slot 5 capacity receipt to verify the shared launcher and wrapper.

Create a private scope file with `destination`, `original_slot`, `ticket`,
`generation`, `signer`, `operation`, and `binary`.
Set `worktree` to the absolute Git directory of the destination worktree.
Set `checkpoint` to the full Git SHA from the signed hold checkpoint.
Use an empty private directory outside the pool for the staged files.

```sh
python3 deploy/native-pool/install-held-provider-alias.py "$POOL_ROOT" "$ALIAS_STAGE" \
  --stage --authorization "$ALIAS_SCOPE" --plugin "$APPROVED_PLUGIN"
```

Review the staged files and `approval.json` before installation.
Use the approved file for each installation attempt.
Installation checks the full plugin tree, the aliases, and the shared source files.

```sh
python3 deploy/native-pool/install-held-provider-alias.py "$POOL_ROOT" "$ALIAS_STAGE" \
  --authorization "$ALIAS_STAGE/approval.json"
```

Use `recover-held.py --check` with the approved recovery arguments when the
guardian lock is free.
Use the same arguments without `--check` to start the isolated slot.
The worker waits for the operator to confirm the signing preflight before it
waits for a claim.
If the launch has no confirmation, reconcile the preserved reservation and
admission before you try another launch.
Use the approved file with `--rollback` to remove the aliases.
Complete the alias rollback before you install the shared provider repair.

### Install the shared provider repair

Use this package only for an independently approved held reassignment to an
isolated slot. The authorization file applies to one destination, original
slot, predecessor ticket, generation, signer, and release operation. Use these
same values for the supervised recovery. The ordinary builder roster stays
in force.

Active Slot 5 pins the original shared `launch.py` and `bin/codex` bytes.
Wait for signed settlement before a live installation.
Wait for the Slot 5 supervisor to exit.
Stop the guardian before you change the shared files.
Stop all other pool supervisors before you change the shared files.
Keep the pool stopped during installation and rollback. Reconcile the destination's
previous supervised attempt before running the installer. Keep the prior
admission, reservation, and supervisor records as incident evidence.

Prepare an authorization JSON object with the fields below. Use the full
approved values. Keep the file private.

| Field | Value |
| --- | --- |
| `destination` | Exact isolated slot name |
| `original_slot` | Original roster slot number |
| `ticket` | Predecessor ticket ID |
| `generation` | Predecessor claim generation |
| `signer` | Retired signer's public key |
| `operation` | Approved release operation ID |
| `binary` | Absolute canonical path of the approved scoped tix binary |
| `transport` | Object with the SHA-256 digests of the reviewed `agent-launch.py` and `codex_preflight.py`, keyed by file name |

Prepare a second JSON object. Use the names `launch.py`, `bin/codex`, and
`rollover.py` as keys. Set each value to the SHA-256 digest from the
independently reviewed source-only preimage. Use the approved installed
agent-turn source with the two transport digests in the authorization. The
held launcher checks both files before it consumes the launch authorization.

Install or resume the installation with the same arguments.

```sh
python3 deploy/native-pool/install-held-provider.py "$POOL_ROOT" \
  --authorization "$HELD_AUTHORIZATION" --preimages "$HELD_PREIMAGES"
```

The installer preserves the modes of the shared source files. It installs
the helper, the destination authorization, and the rollback record with mode
`0600`. The installer rejects changes outside the saved installation state.
The first held launch requires the paired reservations and the consumed
one-use admission. It permits one startup probe, one bound probe, and one
rollover for the signed claim. The wrapper closes the launch lock descriptor
before it starts the Codex binary.

After signed settlement and reconciliation of the destination records, use
the same authorization with `--rollback` to restore the original bytes and
modes. Use the rollback record even if the approved scoped binary is gone.

```sh
python3 deploy/native-pool/install-held-provider.py "$POOL_ROOT" \
  --authorization "$HELD_AUTHORIZATION" --rollback
```

Verify the installer and the provider entry points with the approved
source-only fixture. Put the fixture in the checkout.
Use a fresh disposable plugin installation.
The test uses a local fake executor and a fake claim command.

```sh
python3 -B qa/test_native_pool_held_wrapper.py --source "$SOURCE_ONLY_POOL" \
  --plugin "$DISPOSABLE_AGENT_TURN" -v
```

## Worker updates

Ordinary native-pool slots use the [managed pool launcher](../../integrations/agent-turn/README.md#pool-updates)
with Python 3.11 or newer. Inspect local markers without a signing session
using `python3 -I -B "$PLUGIN/scripts/pool_rollout.py" status "$POOL_ROOT"`.
Check signed leases separately before recovery. To drain all running managed slots manually run
`python3 "$PLUGIN/scripts/pool_rollout.py" drain "$POOL_ROOT"`.

Use `python3 "$PLUGIN/scripts/pool_rollout.py" run-session "$slot/loop" -- COMMAND`
as the outer launcher for a managed one-ticket native slot. Run it from
the slot worktree. Set `TIXOLOGY_IDENTITY_FILE` to the enrolled pointer
and supply the project origin and ID in `TIXOLOGY_ORIGIN` and
`TIXOLOGY_PROJECT`. The wrapper opens unattended signer sessions and
passes `--no-prompt` on macOS.
A signing failure during the first claim admits one automatic relaunch
only after the fresh session confirms that exact attempt was unassigned.
A retained binding or taint stops automatic recovery.

A held provider launch still requires fresh authorization. An update never
replays the one-use launch descriptor or extends the ticket limit.
