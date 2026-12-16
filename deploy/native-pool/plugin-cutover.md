# Upgrade the native pool worker plugin

Use this procedure for the worker plugin that requires `--expected-signer`.
Use the installed operator sources with the builder roster already installed.
The operator patch works with a roster of three or five builders.
Apply the provider-capacity and retained-heartbeat operator changes before
installing cutover. Install cutover last so its snapshot includes those
recovery paths.

## Prepare the release

1. Wait for publication on `main` and for approval of the deployment.
2. Record the full reviewed plugin commit in `REVIEWED_REVISION`.
3. Check that the deployment and the reviewer accept this exact source commit.
4. Set `POOL` to the native pool directory.
5. Set `HOOK_TRUST` to a new file in an operator-owned directory.
6. Run the command with the same Codex version that runs the workers.

```sh
python3 deploy/native-pool/install-plugin-cutover.py "$POOL" inspect-hooks \
  "$REVIEWED_REVISION" > "$HOOK_TRUST"
```

The command reads the plugin hooks in a temporary Codex home. It uses the
Git package files and a temporary configuration. It checks the trust
settings on a second start. Review the hook commands at the reviewed
commit before you approve the hashes.

The installer applies the hook adapter in `plugin-hook-alias.patch` to
the staged package. Review the adapter with the operator change. The
adapter checks the release alias, installed manifest, package version,
and all trusted hook hashes for that release.

Each worker uses its original Codex home. Activation adds a code-only
cache link for the reviewed release. The launch command selects that
alias for one process. Workers that share the home can use their
original plugin at the same time. Keep authentication, configuration,
and profiles in their original locations.

## Install the operator patch

1. Stop the guardian with its approved stop procedure.
2. Run the command.

```sh
python3 deploy/native-pool/install-plugin-cutover.py "$POOL" install-operator
```

The installer saves the original and patched operator sources before
it replaces a source file. If the command stops during installation,
run the same command again. Keep the installer and its patch at the
same revision during recovery. Existing workers can continue on their
current plugin. If a provider launch or denial still belongs to a claimed
generation, keep the current installation until its signed handoff. The
provider recovery protocol needs the exact original launcher and wrapper.

To roll back the operator, first restore each selected worker at its clean
handoff. Stop the guardian, then use the same installer and snapshot:

```sh
python3 deploy/native-pool/install-plugin-cutover.py "$POOL" restore-operator
```

The installer checks every source against its original and patched bytes and
permissions before restoring any file. It retains the private snapshot so
you can repeat an interrupted restore or reinstall the same release.

## Stage a candidate during a live assignment

The ordinary installer defers an upgrade when Codex is using the home. Use
the code-only stage operation on the native pool when a worker must finish
its current assignment before switching.

```sh
python3 deploy/native-pool/install-plugin-cutover.py "$POOL" stage \
  "$SLOT" "$REVIEWED_REVISION" "$HOOK_TRUST"
```

Stage adds the reviewed package and its revision-specific cache alias to
the worker's existing home. It leaves the worker selection, configuration,
authentication and signing state in place. A running host continues with
the hook commands it opened at startup. Stage sets no trust for that host.
Use the activation procedure below for a new launch.

If rollback is needed during a handoff, keep the package and its alias.
Restore requires a stopped worker and signed proof that its handoff is
settled. Retry an uncertain submission with the original operation ID and
signer. Start the restored plugin only after the receipt is verified. Before
retiring an alias or package, verify that no slot selects it, any retained
handoff has settled, and every host and recovery process using its hook
paths has exited.

## Upgrade one worker

Use a newly enrolled dev canary first. Use the canary's own provisioning
receipt. Verify a complete clean handoff and a same-generation restart
on the reviewed release. Record the claim, signer, generation, and
handoff receipt on the tix. Start the roster rollout only after the
coordinator accepts this evidence.

Repeat this procedure for each authorized worker.

1. Verify the prior handoff with a signed read under the worker's own broker.
2. Stop the worker at that clean handoff.
3. Stop the guardian during the change.
4. Set `SLOT` to the worker number.
5. Set `RECEIPT` to the name of the original provisioning receipt in that slot.
6. Use the receipt from the independent provisioning operation.
7. Run the activation command.

```sh
python3 deploy/native-pool/install-plugin-cutover.py "$POOL" activate \
  "$SLOT" "$REVIEWED_REVISION" "$RECEIPT" "$HOOK_TRUST"
```

The installer compares the receipt key with the currently selected
identity and reads the public key through the original broker. It checks
the retained local bindings for unsettled changes and verifies the
handoff with signed reads. It rejects a stopped worker with an unsettled
binding or an active lease.

The installer writes one release selection after the package is in
place. If activation stops before that write, run the same command
again with the same inputs.

Resume the guardian with the approved operator procedure. Use the
ordinary launcher. It checks the live broker before the claim loop.
The recovery launcher checks the same key before it renews a retained
claim. The plugin also checks the key in the Codex executor before a
claim wait. Verify the first claim and read its signer and generation
through that worker's own broker. Check its package revision and signed
handoff before you upgrade the next worker.

The release selection is separate from `plugin-runtime.json`, the
guardian CLI runtime selector, and the identity selector. Keep the
original files and their absence where applicable. Keep the existing
grants, signing session, state directory, detached review authorization,
and checkpoint archive. The guardian keeps its existing authorization checks for detached review.
Check which handoff protocol the plugin and service negotiate for each
canary profile.

## Restore one worker

1. Verify a clean handoff under the worker's own broker.
2. Stop that worker.
3. Stop the guardian during the change.
4. Run the restore command.

```sh
python3 deploy/native-pool/install-plugin-cutover.py "$POOL" restore "$SLOT"
```

Restore verifies the handoff and removes the cutover selection. The
original plugin becomes active again in the same Codex home. The
reviewed package and its cache link stay available for a retry.
Resume the guardian. Verify the restored
package and signer with a signed read. Keep the original receipts
and the operator source snapshot.

## Verify with synthetic credentials

Set `NATIVE_POOL_CUTOVER_SOURCE` to the directory with the installed
operator sources and builder roster. Use the same Codex executable as
the operator. The test copies only operator sources. It creates the slots,
credentials, brokers, configuration, and archives in a temporary directory.

If the checkout does not have the exact source commits for the plugin
versions under test, fetch them from the repository remote. This step applies to
shallow and single-branch checkouts.

```sh
git fetch origin 1196526e705e0b33478c5815a09cd543889f4c00 \
  5fc8d3200718d8938e942b946839820b61c4b617 \
  3e9041e2c0cb5aacbc15941ac00ba99dced5a0af
NATIVE_POOL_CUTOVER_SOURCE="$POOL" python3 -B qa/test_native_pool_plugin_cutover.py -v
```

Run the same suite outside the builder sandbox with
`NATIVE_POOL_CUTOVER_NATIVE_EXECUTOR=1` to check the signing preflight
through the native Codex command executor with a synthetic broker.
Run the signed dev canary before roster activation.
