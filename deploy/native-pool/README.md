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
python3 deploy/native-pool/setup-phase.py "$REVIEW_ROOT" "$LISTENER_SOURCE" "$MONITOR_PUBLIC_KEY"
```

Setup checks the `repository-proposer` file before it changes any files.
Setup applies the intake patch to the listener. It calls `enroll-monitor.py`
to add a scoped entry to `tix/approved-external-proposers.json`. It puts the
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
