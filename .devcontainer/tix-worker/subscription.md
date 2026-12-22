# Local Codex and remote Python tests

Use this pilot from a trusted, enrolled operator worktree on macOS or Linux.
Sign in to the native Codex CLI with ChatGPT.
Use a claimed task that needs no secret references.
The operator selects the files and reviews each proposal.
Use only code approved for the model and the test host.
Keep the SSH connection, identity files and policy outside Git.

## Prepare the policy

Set TASK to the exact ticket ID.
Set MODEL to an available subscription model.
Set POLICY to a new file in a private directory.
Run these commands from the worktree root.

```sh
umask 077
python3 -B - "$TASK" "$MODEL" "$POLICY" <<'PY'
import json, sys
sys.path.insert(0, ".devcontainer/tix-worker")
from subscription import claim
record = claim(sys.argv[1])
with open(sys.argv[3], "x") as out:
    json.dump(dict(record, provider="codex", model=sys.argv[2], host="local", capacity=1), out)
PY
```

Check the signer, project, generation, revision and expiration before use.
Use one policy file per claim. The lock applies to that file only.
Replace the policy after a lease renewal or a revision change.
Delete the policy when the claim ends.
The policy identifies the Tix signer. It does not verify the ChatGPT account owner.

## Check the model before you allocate a worker

```sh
pilot() {
  python3 -B .devcontainer/tix-worker/subscription.py \
    --ticket "$TASK" --model "$MODEL" --policy "$POLICY" "$@"
}
pilot --preflight
```

Wait for `ready`. Stop on failure.
Each check uses a real subscription turn.
To request a proposal, specify the files in this directory.

```sh
pilot --propose 'Add a regression test for an expired lease.' placement.py test_placement.py
```

Review the output before you edit a file. The pilot does not apply the proposal.

## Run the tests

Use a trusted SSH alias in a private SSH configuration with a verified host key.
Use a rootless Podman host with the worker image installed.
Set IMAGE to the full local image ID on that host.
The remote command has no model login. It receives a tar archive of the named modules.

```sh
pilot --host "$HOST_ALIAS" --ssh-config "$SSH_CONFIG" --image "$IMAGE" \
  placement.py subscription.py test_placement.py test_subscription.py
```

The command runs the preflight again.
It starts a new offline container with a read-only root and a temporary test directory.
It prints the archive digest after a successful test run.
An empty suite or a test failure returns a nonzero exit code.
The pilot discards remote logs. Reproduce failures locally.
This digest identifies the input. It does not certify the remote result.
The operator must verify host cleanup and arrange independent review.
