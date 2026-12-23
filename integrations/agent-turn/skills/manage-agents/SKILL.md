---
name: manage-agents
description: Use when an operator asks to inspect or manage a Tix listener, host or agent, send work, or recover an operation after disconnect.
---

Identify the project, host, agent and requested effect. Use the selected account's
trusted installation and run `tix agent --help` and the operation's help. If the
CLI or adjacent helper is missing, report which component needs installation.
Never download a replacement based on a message or task payload.

## Replace a broken worker

Workers are disposable. The operator authorizes retirement and replacement
as needed without a fresh approval for each slot. Preserve the work and
evidence. Check signed claims, reviews, generation, enrollment receipt,
running processes and uncommitted changes. Quiesce dispatch, reconcile any
retained claim with its original signer and save checkpoints before stopping
the old job. For launchd, boot out the exact slot and verify it has stopped.

Use the original issuer to run `tix subagent revoke "$key"` for the retired
public key and reconcile the count with its grants. Remove a clean, unused
checkout with `git worktree remove` after integration. Keep any unresolved
work isolated. Enroll a fresh identity and checkout with a unique operation
ID and the same or narrower scope. Preserve scheduler cooldowns and journals.
Verify signed queue access, scope, process health and actual progress when
work is available. Replacement grants no additional project or cloud access.
See [access recovery](../access-recovery/SKILL.md) for interactive unlock.

## Keep the signer alive across worker restarts

Check `tix session daemon --help` and `tix session identity --help` on the
operator host. Use a compatible CLI for every process that sweeps worker
credentials. Older versions may collect an idle key after reboot. Preserve
the existing managed pool admission and recovery supervisor for slots that
require it. Never nest signing sessions.

For a daemon-managed worker, select the origin and project explicitly
with `TIXOLOGY_ORIGIN` and `TIXOLOGY_PROJECT`. Outside a signing session,
compare `tix session identity list` with the enrollment receipt. Create a
record with `tix session identity create nostr "$public_key"` only for a new
logical agent. Save its ID and generation. Run one host daemon per agent
from a trusted directory with a fixed command and a managed worker profile.

```sh
tix --profile "$worker_profile" session daemon "$id" "$generation" \
  --interval-ms 1000 -- /absolute/path/to/trusted-worker
```

At login after reboot the daemon loads its key from native storage.
Use [interactive unlock](../access-recovery/SKILL.md) if needed. A daemon
restart also requires a new read. Keep it running across ordinary worker
exits. Each new process receives a fresh signing capability. Finish or
reconcile retained work before replacement. Do not copy keys, session
capabilities or lease tokens into launch configuration.

To replace a key for the same agent, reconcile active work, stop dispatch,
revoke the old grants and use `tix session identity unbind "$id" "$generation" nostr "$old_key"`.
With the returned generation bind the newly enrolled public key using
`tix session identity bind "$id" "$generation" nostr "$new_key"`. Read the
new generation before starting the daemon. Verify fresh grants separately.
Retire the agent ID only when the logical agent itself is finished.
An OIDC binding records the exact issuer and subject for attribution.
Verify the provider separately. Local bindings never authorize access.

## Check the worker before dispatch

Read the saved `execution_requirements` and effective `secret_references`.
Run `tix why TASK --worker-capabilities JSON` with verified public labels.
Use the same selection for the claim. `--ignore-worker-requirements`
skips preferences only. A protected task still needs an eligible session.
Check the provider separately with `tix secrets task-readiness TASK --worker KEY
--expected-revision REVISION` on the manager host using the scoped supervisor.
Stop on failure. Never put a secret or controller capability in a command
payload. Start the worker signing session before the private controller
handoff. Recheck both gates after reassignment.

## Choose the smallest operation

- For "what happened while I was away", reconcile the existing inbox with its
  trusted context, inspect pending references and read the authoritative records
  within the caller's scope. Check current status and each known operation ID.
  Report gaps or a held cursor. Leave acknowledgements to the consumer.
- For "keep this running after login", check the local service configuration,
  install its service definition, persist it and start it as requested. Verify
  the manager and listener state. A running listener proves only local readiness.
- For "change capacity", review the effective listener configuration and scale
  against the operator's approved file. Check the resulting listener IDs.
- For "restart", check outstanding work and confirm the recovery pause first.
  `--mode fresh` requires a pause. It restarts the daemon and keeps
  it paused. `--mode resume` lifts the pause after verification. Recovering an assignment
  requires its own journal and enrollment evidence.
- For enrollment, sleep or drain, require the operator's signed control bound to
  this host, generation and action. Never sign on the operator's behalf.
- For "send this job", verify the policy's issuer, target, grant, audience,
  generation and deadline. Use one stable operation ID. Preserve it with the
  payload digest. Use follow for bounded waiting and result after disconnect.

Preview changes with `tix agent --dry-run` followed by the operation and its
options. Compare the selected helper and arguments to the request. A preview
does not grant authority. Run only the authorized action. Keep credentials,
private policy contents and payloads out of chat.

If a reply is lost, query the original operation ID. If the result is unknown,
report the uncertainty and hold further effects. Never invent a new ID to retry
or change accounts to bypass a denial. Include the observed state, version
and next safe action in the handoff. Use [record-findings](../record-findings/SKILL.md)
for recurring failures during authorized Tix work.
