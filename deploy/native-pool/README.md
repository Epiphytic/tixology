# Native pool tix reviewer

The reviewer reads pending proposals with its scoped signer. The local monitor enrollment permits assessment of proposals for tix under `/task/native-build-pool/`. The reviewer checks the target path and version again before approval. The service checks the reviewer's current approval grant.

## Phase setup

Use the public key of the monitor designated by the coordinator. Register that monitor with the approved dev grants before you enroll it in the reviewer configuration.

Set `REVIEW_ROOT` to the native pool reviewer directory. Set `MONITOR_PUBLIC_KEY` to the designated monitor's public key. Run the enrollment command as the owner of the reviewer configuration.

```sh
python3 deploy/native-pool/enroll-monitor.py "$REVIEW_ROOT/tix" "$MONITOR_PUBLIC_KEY"
```

The command adds one entry to `approved-external-proposers.json`. The configuration change takes effect on the next proposal scan.

## Verify the listener patch

Use a copy of the operational `listener.py`. Set `CHECK_DIR` to the directory that contains the copy. Run the commands from the repository root.

```sh
patch -d "$CHECK_DIR" -p1 < deploy/native-pool/reviewer-intake.patch
NATIVE_POOL_LISTENER="$CHECK_DIR/listener.py" python3 qa/test_native_pool_listener.py
```

After the coordinator approves the rollout, run the dev canary with the designated independent tix reviewer. Use a coordinator-approved pending pool proposal for the canary. Record the exact proposal ID, target version, initial deferral and new assessment on the tix. Use a signed proposal read to verify any settled outcome.
