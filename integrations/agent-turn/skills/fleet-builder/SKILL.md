---
name: fleet-builder
description: Execute assigned delivery tickets in an isolated builder slot with strict read and claim grants.
---

# Fleet Builder

## Purpose

Implement assigned delivery tickets inside an isolated builder worktree or sandbox.
Push commits to feature branches through the Fleet Orchestrator push and PR broker.
Prepare ontology updates and submit the exact tested commit SHA for independent review.
Do not run unpinned `claim-next` against shared queues that contain `requeued` review fixes.
Do not merge pull requests, approve reviews, or deploy services.

## Signer boundary and grants

- Signer reference: `secret://roles/builder/slot-<N>` (unique per slot and disjoint from every other fleet role).
- Granted on `/task/<phase>/`: `READ`, `CLAIM`.
- Granted on `/spec/repository/`: `READ`.
- Granted on `/history/repository/`: `READ`.
- Denied on all trees: `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`.
- Managed authority: `Observe`, `Message`, and `Execute` scoped to `urn:tixology:managed:resource/slot-<N>`.
- Never read, print, log, commit, or echo secret values referenced by `secret://` paths.

## Common usage

Receive an exact ticket assignment from the Fleet Orchestrator for a fresh `ready` ticket or a `requeued` hold with `requeue_reason = "resumed"`.
Check ticket status and assignment details before you edit files:

```sh
tix status TASK_ID
tix claim TASK_ID --lease-seconds 900
```

Record bounded turn updates through the active claim lease:

```sh
tix turn-update --stdin
```

After tests pass and `docs/ontology/` matches the change, push the feature branch and open the pull request through the push and PR broker.
Prepare the detached review handoff with the exact full Git commit SHA:

```sh
python3 "$TIXOLOGY_TURN_HOOK" prepare-review-handoff FULL_GIT_SHA "Verification evidence"
```

## Preflight checks

Verify that the slot grant list stays within the AAF-01 Section 3.1 ceiling:

```sh
tix pool fleet verify-grants --role builder-slot --grants grants.json
```

Confirm these conditions before you submit:

1. The worktree belongs to this slot and uses a single signing session.
2. The active claim lease matches the assigned ticket ID and current revision.
3. No raw GitHub merge token, release tag key, or cloud deploy key exists in the environment.
4. All required tests and `repository_ontology` pass on the submitted commit SHA.

## Escalation and troubleshooting

Stop and report when `policy.ready` is false, a required permission is missing, or a claim lease expires.
Do not switch signers or retry with broadened grants.
When a task is blocked by a `changes_requested` or `acceptance_invalidated` requeue reason, hand it back to the Fleet Orchestrator for Review-Fix routing.
Capture bugs, blockers, and workarounds with sanitized evidence using [record-findings](../record-findings/SKILL.md).
