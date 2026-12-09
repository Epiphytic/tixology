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
