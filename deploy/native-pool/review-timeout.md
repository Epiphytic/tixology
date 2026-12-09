# Proposal review timeout

The proposal listener starts the independent reviewer in a new process session. The communication timeout is 240 seconds. At timeout, the listener sends SIGTERM to the reviewer process group. It gives the reviewer one second to stop its tools. Then it sends SIGKILL to the same group and waits up to two seconds for the reviewer. The listener closes the pipes and reports the timeout. The proposal stays pending and is available for a subsequent review.

## Check a copy of the listener

Set `BASELINE_LISTENER` to the path of a private copy of the installed `listener.py`. Run this command from the repository root.

```sh
NATIVE_POOL_LISTENER="$BASELINE_LISTENER" python3 -B -m unittest qa.test_proposal_review_timeout -v
```

The test uses a disposable reviewer and simulated proposal responses. It checks the old timeout, the repair, subsequent approval, and installer behavior. Record the result before installation.

## Install the update

After independent review and coordinator approval, stop all proposal listener processes that use the target file. Set `REVIEW_DIR` to the review directory that contains the installed `listener.py`. Run this command from the repository root.

```sh
python3 deploy/native-pool/install-review-timeout.py "$REVIEW_DIR"
```

Keep the backup path from the installer output. If the installer reports an unsupported source, retain the current listener and report the difference to the coordinator. Start the same listener roles after installation. Check the current proposals and the decision records. Use the coordinator-approved review canary to check a timeout and a subsequent independent verdict.

To restore the prior listener, stop the proposal listener processes. Restore `listener.py` from the installer backup. Start the same listener roles. Keep the review and decision records.
