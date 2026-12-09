# Verify the native pool capacity change

The native pool monitor and sentry run from a private state directory. The
patch applies to the existing `observe.py`, `sentry.py`, `health_signals.py`,
and `test_health_signals.py` files in that directory.

A tix that has been open for at least three minutes can cause a queue wake.
The observer first checks for a verified idle slot. It uses the slot's
selected signer to read the tix in its latest local binding. A matching
live generation counts as occupied. A completed or signed released
predecessor and a live, unchanged claim wait establish idle capacity.
Missing or mismatched evidence gives an unknown result.

The observer checks the signed ready list with the same idle slot signer.
It keeps only ready tix that match monitored open tix. It uses the last
task path to read the next page. A failed ready read gives no evidence
for a queue wake from that slot. The sentry repeats the idle and signed
ready checks before it uses a queue alert. The periodic process, lease,
and review checks continue.

A host receipt records the process user ID and start time. The observer
reports a live host when the current process matches this identity.
A terminal receipt or a missing process reports an exit. An old receipt
for a live PID gives an unknown result when it has no process identity.
The same result applies when the process check cannot read the identity.

Run these commands from the repository root. Set `monitor_dir` to the
absolute path of the private monitor directory.

```sh
repo=$(git rev-parse --show-toplevel)
fixture=$(mktemp -d)
cp "$monitor_dir"/{observe,sentry,health_signals,test_health_signals}.py "$fixture/"
cp "$repo/integrations/native-pool/slot_capacity.py" "$fixture/"
git -C "$fixture" apply --check "$repo/integrations/native-pool/monitor.patch"
git -C "$fixture" apply "$repo/integrations/native-pool/monitor.patch"
(cd "$fixture" && python3 -m unittest test_health_signals)
python3 "$fixture/sentry.py" --test
python3 -m py_compile "$fixture/observe.py"
python3 qa/test_native_pool_slot_capacity.py
```

The tests use a fixed clock and simulated signed responses. The sentry
classifier test exits before it starts the supervision loop.

## Qualify recovery after lease expiry and reassignment

Use a disposable copy of the native pool runtime that has the signed
detached-release receipt reader. Install the hourly observer from this
checkout with its normal installer. The fixture exercises fresh installation,
repeat installation, upgrade and rollback before checking retained custody.

```sh
repo=$(git rev-parse --show-toplevel)
pool_fixture=$(mktemp -d)
observer_fixture=$(mktemp -d)
cp "$pool_dir"/{guardian,rollover,recovery-common,detached_release}.py "$pool_fixture/"
python3 -B deploy/hourly-build-check/install.py "$observer_fixture"
cp "$repo/integrations/native-pool/expired_reassignment.py" "$pool_fixture/"
git -C "$pool_fixture" apply "$repo/integrations/native-pool/expired-reassignment.patch"
python3 qa/test_native_pool_expired_reassignment.py "$pool_fixture" --host native --cli "$test_cli" --native "$test_native"
python3 qa/test_native_pool_expired_reassignment.py "$pool_fixture" --host workerd --cli "$test_cli"
python3 qa/test_native_pool_retained_checkout.py --runtime "$pool_fixture" --observer "$observer_fixture"
```

Set `pool_dir` to the installed pool runtime directory. Set
`test_cli` and `test_native` to absolute paths for disposable testing.
Build the Workerd bundle before the fixture if the build exceeds the local
fixture time limit. Use `--worker-config` with a local configuration for that
bundle.

The guardian records the signed lease deadline and the supervisor process
start time while the supervisor runs. A later signed status must show an
active lease for a different signer and generation after that deadline.
The old supervisor and its process group must have exited. The guardian
checks the prior binding, Git commit, and delivery queues before it starts
the normal claim wait.

The rollover checks the same reassignment and the exact successor binding.
An initial rollover requires a fresh claim from the normal claim wait. A
recorded rollover can resume for the same successor claim. The rollover saves
the predecessor commit under a generation-specific Git ref. It retains the
binding files, delivery records, and existing archives. A missing process
record, missing signed lease deadline, or uncertain read stops recovery.

A retained checkout can supply host evidence when the protected enrollment
matches the exact claim and the managed host uses a binding in the slot loop.
The observer checks the signed lease, scoped broker, process ancestry, and
the working directories of the broker and host. It reads command evidence
from the retained checkout. The guardian uses this observation to prevent a
second host for that claim. The retained-checkout fixture supplies process
and enrollment observations and runs a test in the retained checkout.

A start attempt without a launch record requires operator reconciliation.
Keep the checkpoint while you verify the broker process and the signed claim.
An uncertain retained-host read stops guardian dispatch for that enrollment.

## Native pool rollover receipts

The native pool operator runtime is outside this repository. The receipt
patch applies to the runtime with the lease expiry and reassignment patch
installed. Install these patches after independent review and operator
approval for the slot.

The runtime can read an immutable release receipt with the operation ID.
An older slot record can omit that ID. The runtime uses the signed tix,
claim, and generation to find the receipt, then reads it again by operation
ID. The signer must have task read and claim authority. For a review
submission, the receipt must identify the checkout commit. For a hold,
the receipt must contain the checkpoint for that commit.

The launcher records the operation ID, revision, and checkout commit in
`active.json` before it changes the checkout. After rollover, the
`prior_release` entry in `rollovers.ndjson` contains the same fields.
A generation-specific Git ref preserves the released checkout.

If the same signer claims the same tix again, the launcher verifies the
current claim before it reuses the checkout. An exact release receipt can
identify the candidate commit. The launcher keeps this commit and records
the previous release under `prior_release` in `active.json`.

If there is no release receipt, the launcher requires one applicable
retained binding for the previous claim. It checks that the task journals
contain no pending entries. The checkout commit must match the commit
in the active record or in the stale restart record. A stale restart
record must also match the previous binding and the worktree. These checks
also apply when an older active record has missing claim fields.
An expired reassignment checkpoint keeps its existing recovery checks.
The launcher stops a same-tix reclaim if that checkpoint applies.
For idle recovery, the guardian checks signed completion first.
If the tix is complete, an expired reassignment checkpoint does not stop idle
recovery. If the tix is open, the checkpoint stops detached receipt recovery.
The guardian also stops detached receipt recovery while the previous generation
is still claimed.
The launcher stops if it cannot verify the checkout. It stops if the
worktree has changes or if a Git operation is in progress.

## Check the patches

Put copies of the operator files in a private staging directory. Use
`TIXOLOGY_POOL_TEST_RUNTIME` to identify that directory. Copy
`detached_release.py`, `guardian.py`, `recovery-common.py`, and
`rollover.py` from the regulated operator root. For a runtime with the
lease expiry and reassignment patch, also copy `expired_reassignment.py`.
Copy `guardian_013.py` and `runtime_013.py` from the reviewed generic
runtime staging directory. The fixture applies the lease expiry and
reassignment patch when the source files come from the legacy runtime.
Run this command from the repository root.

```sh
TIXOLOGY_POOL_TEST_RUNTIME="$staging" python3 -B qa/test_native_pool_rollover.py
```

Run the receipt tests with the verified legacy files. Repeat the tests
with the verified installed lease expiry and reassignment files. The fixture
uses temporary Git checkouts and a CLI fixture. The signed service tests use the
`detached_claim_review` suite.

Use `qa/detached_release_upgrade.py` to check a service upgrade with the
actual CLI and signer. Select `native` for SQLite or `workerd` for the
local Worker. Supply the old and new native binaries or Wrangler
configuration files as the two arguments after the host. Set
`--previous-schema` to the original schema version (`47`, `50`, or `51`). Supply the fixture signer with
`--signer` and the CLI with `--cli`. Use `--pool` to select the copied
operator files.

## Install and roll back

Make a backup of the project database before the service upgrade.
Start the service with schema 52 before you install the operator
patches. The service adds an index to the existing receipt table when
it opens the project. Read an earlier release by claim. Compare it
with the receipt read by operation ID.

Stop the operator processes that use the files before you replace them.
Keep private copies of the reviewed runtime files. For a legacy runtime,
install the lease expiry and reassignment patch first. Include its
`expired_reassignment.py` module. Check the receipt patch against a copy
of the installed files. Apply it to the regulated operator root only
after the check and tests pass.

```sh
git -C "$pool" apply --check "$repo/integrations/native-pool/rollover-receipt.patch"
git -C "$pool" apply "$repo/integrations/native-pool/rollover-receipt.patch"
```

If the forward check fails, check `git apply --reverse --check` with the
same files and patch. A successful reverse check identifies an installed
patch. If both checks fail, stop and inspect the runtime files.

For the generic runtime, first install the regulated receipt patch.
Then check and apply
`rollover-receipt-generic.patch` in the directory that contains
`guardian_013.py`. Use the patched `detached_release.py` with both
runtimes. If you apply the generic patch first, the generic guardian
can still verify completed predecessors. It stops a detached restart
until the regulated receipt helper is available.

Use the signed receipt lookup on a service with the claim lookup route
before you restart a slot with a replaced predecessor receipt. A rollback
of the CLI or plugin can use the patched operator runtime. If the operator
runtime must also roll back, verify that the slot has a recorded operation
ID and that a signed direct read returns that exact release before you
resume it. Stop the slot if verification fails. Restore the runtime files
from immediately before the receipt patch to keep reassignment recovery.
Keep the slot state and the Git refs.

An older service rejects a project with schema 52. Keep the service
that supports schema 52 during a CLI or operator rollback. To restore
an older service, use its compatible project backup.
