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

Apply these patches to copies of the native pool runtime and hourly observer.
Use the runtime with the signed detached-release receipt reader. Use the hourly
observer with protected checkout enrollment. Copy the files from the installed
runtime into disposable directories before you apply the patches.

```sh
repo=$(git rev-parse --show-toplevel)
pool_fixture=$(mktemp -d)
observer_fixture=$(mktemp -d)
cp "$pool_dir"/{guardian,rollover,recovery-common,detached_release}.py "$pool_fixture/"
cp "$hourly_dir"/{native_pool,supervision}.py "$observer_fixture/"
cp "$repo/integrations/native-pool/expired_reassignment.py" "$pool_fixture/"
git -C "$pool_fixture" apply "$repo/integrations/native-pool/expired-reassignment.patch"
git -C "$observer_fixture" apply "$repo/integrations/native-pool/retained-checkout-observer.patch"
python3 qa/test_native_pool_expired_reassignment.py "$pool_fixture" --host native --cli "$test_cli" --native "$test_native"
python3 qa/test_native_pool_expired_reassignment.py "$pool_fixture" --host workerd --cli "$test_cli"
python3 qa/test_native_pool_retained_checkout.py --runtime "$pool_fixture" --observer "$observer_fixture"
```

Set `pool_dir` and `hourly_dir` to the installed runtime directories. Set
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
