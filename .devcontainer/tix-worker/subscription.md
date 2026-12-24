# Local Codex, Claude Code or Antigravity and remote tests

Use this pilot from a trusted, enrolled operator worktree on macOS or Linux.
Sign in locally with the native CLI for your selected subscription.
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

For Claude Code, set MODEL to `opus` or an exact Opus model ID such as
`claude-opus-5-6` and change the example to `provider="claude"` before running it.
Use the native first-party login in the operator's home directory.
The pilot runs in a temporary directory with only HOME, USER and PATH.
The CLI manages renewal. If you see `login_required`, sign in locally again.
The pilot disables tools and session persistence and checks the model reported
in the response. It rejects API and cloud modes without retrying another provider.
Use Claude for preflight, proposals and dispatch to an existing worker.
Only Codex supports allocation.

Check the signer, project, generation, revision and expiration before use.
Use one policy file per claim. The lock applies to that file only.
Replace the policy after a lease renewal or a revision change.
Delete the policy when the claim ends.
The policy identifies the Tix signer. It does not verify the provider account owner.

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

The SSH process receives only HOME, USER and PATH. Configure IdentityFile in the private config.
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

## Run one Rust module

For a module that uses only the Rust standard library, select one file under
`crates/`. Use an image that contains the Rust compiler and linker.
Do not specify Python files in this mode.

```sh
pilot --host "$HOST_ALIAS" --ssh-config "$SSH_CONFIG" --image "$IMAGE" \
  --rust-test crates/agent-session/src/model_access.rs
```

The pilot sends one regular file of at most 64 KiB as `module.rs`.
It rejects symbolic links. The container compiles the file with Rust 2024
and runs its unit tests. It requires at least one passing test. An ignored test does not count.
Run the Cargo suite separately to check the crate integration.

## Native admission interface

Use the [model access ledger](../../crates/agent-session/src/model_access.rs)
at the admission authority. The Rust interface does not read credentials.
The Python pilot still checks its separate operator policy.

1. Authenticate the user and tenant. Verify the provider, model, host, task,
   claim generation and mode against independent policy.
2. Construct an approval with the authorized placement and both expiration
   times in Unix milliseconds. The Python policy uses Unix seconds.
3. Use one synchronized ledger for each concurrency limit. Check readiness.
   Call `start` to reserve a slot. A readiness check does not reserve a slot.
4. Check the grant against the current binding before use. Revoke it when
   the claim changes or ends. A renewal requires a new approval for the
   same binding and placement. It cannot extend past either expiration.
5. After a process restart, require a new admission. The ledger is in memory.
   The grant ID is a local index. Never use it as a network credential.

| Mode | Interface and restrictions |
| --- | --- |
| Native subscription | Keep the user's sign-in and renewal in the official local runtime. The pilot uses Codex CLI. Use [Claude Code](https://code.claude.com/docs/en/legal-and-compliance) and [Antigravity](https://antigravity.google/docs/faq/) only through supported interfaces. |
| Delegated OAuth | Require explicit client consent and provider approval for the placement. Review the [OpenAI client restrictions](https://developers.openai.com/siwc/token-sharing-open-source/) before enabling an adapter. A local sign-in gives no remote permission. |
| API | Require explicit billing approval and an authorized connector reference. Never select this mode after a subscription failure. |

The ledger uses the Rust standard library. It adds no SDK or token reader.
Do not use third-party adapters that extract native session credentials or
call private subscription endpoints. Store only logical references on tickets.
The ledger authorizes operations. Provider adapters must perform renewal
and stop the associated processes on revocation.

## Gate an operator provisioner

For a single allocation, use `pilot --allocate` instead of a separate
`--preflight` and a manual start. This command supports native Codex only.
It makes a fresh model request each time. It requires the exact model
in the CLI diagnostic header and an exact `READY` reply. A CLI format
change can cause a refusal. The header reports the CLI selection.
It does not attest to the serving model or the account owner.

Use an operator-controlled directory outside the checkout.
Set its permissions to 0700. Install a reviewed POSIX shell script in it.
Use a regular file of at most 64 KiB with permissions 0700.
Start it with `#!/bin/sh` and a newline.
Add these fields to the private policy before you run the pilot.

- Set `provisioner` to the absolute physical path of the script.
- Set `sha256` to its lowercase SHA-256 digest.

Never take the policy or script from a ticket or model response.
Run the command with the policy lock held by the pilot.
It rechecks the claim after inference. The reply expires after 15 seconds.
The shell reads the verified script from a separate file descriptor.
Commands in the script receive empty standard input.
The working directory is the script directory. The environment includes
only HOME, PATH and USER. Use trusted absolute program paths.
The script runs with local operator permissions. It must enforce the
approved account, cost limit, automatic deletion deadline and cleanup.
Do not start background services. The pilot stops the process group
when the script exits or after 180 seconds. It discards helper output.
A timeout does not prove that allocation failed. Reconcile provider
inventory before a retry. The pilot does not delete resources itself.

### Antigravity on the operator host

Set MODEL to `gemini-pro-orchestrator-neon` and use `provider="antigravity"`
in the private policy example. Use a dedicated local account with a reviewed
native subscription login, home settings, tools, plugins and hooks. Only
select files and instructions you trust and may share with the provider.
The CLI can retain conversations in the account even after the temporary
working directory is removed.

Use `pilot --preflight` for a fixed READY prompt in plan mode. The explicit
`gemini-4-neon-low`, `-medium`, `-high` and `-xhigh` selections remain
limited to this probe. With Orchestrator, use `pilot --propose` to send one
proposal request via stdin in sandboxed auto mode. Review its output manually.
Auto mode may approve tools. The no-tools prompt and one-turn response checks
cannot enforce tool isolation. The pilot rejects unsupported policy permissions
and never requests a permission bypass. Use it only on tickets whose permissions
allow this mode.

Run the remote test command above against an existing trusted worker after
reviewing the selected source. Only tests run remotely. Keep the provider
login local. The pilot cannot allocate hosts with Antigravity or approve
reviews. The agy 1.6.4 response does not attest the served model, account
or billing mode. A successful response confirms only that the CLI accepted
the requested selection.
