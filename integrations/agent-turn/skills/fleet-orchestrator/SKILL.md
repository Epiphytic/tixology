---
name: fleet-orchestrator
description: Supervise fleet slots, exact-ID queue routing, delegable grants, release-notes dispatch, and the push and PR broker.
---

# Fleet Orchestrator

## Purpose

Run the unified `tix-agentd` Fleet Orchestrator daemon to manage worker slots, heartbeats, exact-ID `requeue_reason` routing, graceful drains, and crash recovery.
Host the authenticated push and PR broker and split CI review issuer key custody so Builder, Review-Fix, and Reviewer never hold raw GitHub App or issuer keys.
Dispatch release-notes integration items for accepted `releases/vX.Y.Z.md` pull requests.
Do not approve detached reviews, merge pull requests, or publish releases.

## Signer boundary and grants

- Signer reference: `secret://roles/fleet-orchestrator` (disjoint from all worker, reviewer, integrator, release, and doctor keys).
- Granted on `/task/`: `READ`, `WRITE`, `CLAIM` (delegable `READ` and `CLAIM` for slot enrollment only).
- Granted on `/spec/repository/`: `READ` (delegable).
- Granted on `/history/repository/`: `READ` (delegable).
- Denied on all trees: `APPROVE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`.
- Managed authority: `Observe`, `Lifecycle`, `Configure`, `Provision`, and `Delegate` on `urn:tixology:managed:resource/...`.
- Policy boundary: Do not close out detached reviews or approve ordinary proposals even though `WRITE` allows those actions on the server.
- Never print, log, commit, or echo secret values referenced by `secret://` paths.

## Common usage

Resolve configuration, route work items deterministically, and inspect status.
With the shipped `.tixology/config.toml`, `[listeners.fleet_orchestrator]` has `enabled = true` (`resolve` exits non-zero if the effective config disables it):

```sh
tix pool fleet resolve --config .tixology/config.toml --no-overlay
tix pool fleet route --items items.json --config .tixology/config.toml --no-overlay
tix pool fleet status --state-dir /path/to/fleet-state
tix pool fleet drain --state-dir /path/to/fleet-state --reason "maintenance" --timeout-secs 300
tix pool fleet resume --state-dir /path/to/fleet-state
```

Manage slot lifecycle, revocations, release-notes dispatch, and signed snapshot reconciliation:

```sh
tix pool fleet provision-slot --state-dir /path/to/fleet-state --slot-id slot-1 --role builder --signer-npub NPUB
tix pool fleet assign-slot --state-dir /path/to/fleet-state --slot-id slot-1 --task-id TASK_ID --claim-id CLAIM_ID --generation GEN --claim-revision 1 --operation-id OP_ID --lease-expires-at EPOCH
tix pool fleet heartbeat-slot --state-dir /path/to/fleet-state --slot-id slot-1
tix pool fleet release-slot --state-dir /path/to/fleet-state --slot-id slot-1
tix pool fleet quarantine-slot --state-dir /path/to/fleet-state --slot-id slot-1 --reason "stalled lease"
tix pool fleet revoke-handoff --state-dir /path/to/fleet-state --handoff handoff.json
tix pool fleet revoke-slot --state-dir /path/to/fleet-state --handoff-operation-id OP_ID --grant-id GRANT_ID --origin ORIGIN --orchestrator-key-file orch.key
tix pool fleet enqueue-release-notes --state-dir /path/to/fleet-state --task-id TASK_ID --tag vX.Y.Z --pr-number PR_NUM --head-sha HEAD_SHA --review-receipt-id RECEIPT_ID
tix pool fleet reconcile --state-dir /path/to/fleet-state --snapshot snap.json --trusted-signer ORCH_PUBKEY
tix pool fleet tick --state-dir /path/to/fleet-state --snapshot snap.json --trusted-signer ORCH_PUBKEY
```

Launch the authenticated push and PR broker and split CI issuer server, or control the daemon directly:

```sh
tix pool fleet broker \
  --bind 127.0.0.1:0 \
  --bare-repo /path/to/bare.git \
  --state-dir /path/to/broker-state \
  --enrollment enrollment.json \
  --issuer-key-file issuer.key \
  --tix-origin https://tix.dev.epiphytic.org \
  --allow-loopback-http
tix-agentd --root /path/to/daemon fleet-status
tix-agentd --root /path/to/daemon fleet-drain --reason "maintenance" --timeout-secs 300
tix-agentd --root /path/to/daemon fleet-resume
tix-agentd --root /path/to/daemon fleet-reconcile
```

## Preflight checks

Verify that the Fleet Orchestrator grant list matches the AAF-01 Section 3.6 ceiling:

```sh
tix pool fleet verify-grants --role orchestrator --grants grants.json
```

Confirm these conditions before you resume work admission:

1. Routing sends fresh `ready` and `requeue_reason = "resumed"` items to Builder, and `changes_requested` or `acceptance_invalidated` items strictly to Review-Fix.
2. Snapshots passed to `reconcile` and `tick` carry a valid BIP-340 signature from `trusted_signer`.
3. Builder slot revocation revokes server grants before marking the slot revoked locally.
4. Scoped CI plan delegations limit automated approval to `pr_review` checks on `epiphytic/tixology`.

## Escalation and troubleshooting

Quarantine a crashing or unresponsive slot before assigning replacement work.
Reconcile uncertain writes against signed server receipts before retrying a task.
Park a ticket in `held` and alert Agent Doctor or the controlling session after bounded recovery attempts expire.
Record persistent orchestration failures with sanitized evidence using [record-findings](../record-findings/SKILL.md).
