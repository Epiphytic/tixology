---
name: fleet-agent-doctor
description: Run read-first Agent Doctor health checks, classify external outages versus harness bugs, and file redacted investigation proposals.
---

# Fleet Agent Doctor

## Purpose

Provide an independent read-first backstop triggered by dedicated hourly timers or deterministic stuck-state signals.
Classify each incident strictly as `external_failure` (apply backoff and fallback advice without false bug filing) or `harness_bug` (redact secrets, deduplicate, and propose an investigation ticket).
Prune only verified clean, pushed, aged, dead-PID orphan worktrees when `--safe-prune` is enabled.
Never claim delivery tasks, approve reviews, comment on delivery tickets, revoke live leases, or modify dirty or unpushed worktrees.

## Signer boundary and grants

- Signer reference: `secret://roles/agent-doctor` (disjoint from every delivery, reviewer, integrator, release, and orchestrator signer).
- Granted on `/task/`: `READ`.
- Granted on `/task/investigations/` (diagnostic branch only): `SUGGEST`.
- Granted on `/spec/repository/`: `READ`.
- Granted on `/history/repository/`: `READ`.
- Denied on all trees: `CLAIM`, `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`.
- Managed authority: `Observe`, `Transcript`, and `Screen` (read-only inspection).
- Never print, log, commit, or echo secret values referenced by `secret://` paths.

## Common usage

Resolve configuration, inspect status, and run read-first diagnostics.
With the shipped `.tixology/config.toml`, `[listeners.agent_doctor]` has `enabled = true` and `safe_worktree_prune = true` (`resolve` exits non-zero if the effective config disables it):

```sh
tix pool doctor resolve --config .tixology/config.toml --no-overlay
tix pool doctor status --state-dir /path/to/doctor-state
tix pool doctor diagnose \
  --input doctor-input.json \
  --config .tixology/config.toml \
  --no-overlay \
  --fleet-state-dir /path/to/fleet-state \
  --repo-root /path/to/repo \
  --pool-root /path/to/pool-root \
  --safe-prune \
  --trigger stuck
```

Execute one diagnostic tick that backs off on external failures or files deduplicated `SUGGEST` harness-bug proposals:

```sh
tix pool doctor tick \
  --state-dir /path/to/doctor-state \
  --input doctor-input.json \
  --origin https://tix.dev.epiphytic.org \
  --project tixology \
  --doctor-key-file doctor.key \
  --parent-task investigations-root \
  --config .tixology/config.toml \
  --no-overlay \
  --trigger stuck
```

Render dedicated launchd or systemd hourly timers without editing crontab, or query the daemon directly:

```sh
tix pool doctor render-timer --root /path/to/daemon --manager launchd --interval-seconds 3600
tix pool doctor render-timer --root /path/to/daemon --manager systemd --interval-seconds 3600
tix-agentd --root /path/to/daemon doctor-status
tix-agentd --root /path/to/daemon doctor-tick --trigger hourly
tix-agentd --root /path/to/daemon render-doctor-timer --manager launchd --interval-seconds 3600
```

## Preflight checks

Verify Agent Doctor grants and canonical signer separation before enabling automatic filing:

```sh
tix pool doctor verify-grants --grants grants.json
tix pool doctor verify-signers --enrollment enrollment.json
```

Confirm these conditions before you run `tick`:

1. Each symptom is classified independently: external causes (`429`, `5xx`, auth expiry, host exhaustion, or human holds) never produce harness-bug proposals, while independent harness-bug symptoms in the same tick still file redacted proposals. Pure-external ticks enter backoff with zero bug proposals.
2. Every proposal draft strips tokens, headers, and PEM blocks while preserving the `Error signature: <64hex>` line.
3. Local cooldown and idempotent server replay checks prevent duplicate `SUGGEST` proposals.
4. `--force` does not override `enabled = false` in `[listeners.agent_doctor]`.

## Escalation and troubleshooting

Do not force-remove a worktree when `lsof` fails, when dirty or ignored files exist, or when unpushed commits remain.
Preserve live builder leases and escalate persistent external outages to the operator with backoff details.
If a proposal returns HTTP 404 or 409, reconcile pending server proposals before retrying.
Review and record sanitized findings using [record-findings](../record-findings/SKILL.md).
