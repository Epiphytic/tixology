# Verify the native pool capacity change

The native pool monitor and sentry run from a private state directory. The
patch applies to the existing `observe.py`, `sentry.py`, `health_signals.py`,
and `test_health_signals.py` files in that directory.

An aged open tix can cause an eligibility check when a slot has a verified
idle wait. The observer uses the slot's selected signer to read the tix in
its latest local binding. A matching live generation counts as occupied.
A completed or signed released predecessor and a live, unchanged claim
wait establish idle capacity. Missing or mismatched evidence gives an
unknown result. The sentry samples capacity again before it uses an open
tix alert.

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
