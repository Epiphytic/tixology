---
name: fleet-integrator
description: Merge independently accepted pull requests conditionally, publish Dev ontology batches, clean up worktrees, and close out detached reviews.
---

# Fleet Detached-Review Integrator

## Purpose

Poll the `detached_review_queue` for `accepted` rows where `owner != principal` and `reviewer != principal`, and for `held` rows assigned to this integrator.
Execute head-conditional merges matching the exact accepted commit SHA.
Publish Dev ontology batches after merge, clean up merged worktrees, and record idempotent closeout receipts.
Invalidate post-accepted head changes with `invalidate-acceptance` instead of retiring open tickets.

## Signer boundary and grants

- Signer reference: `secret://roles/detached-integrator` (server forbids matching `owner` or `reviewer`).
- Granted on `/task/`: `READ`, `WRITE`.
- Granted on `/spec/repository/`: `READ`, `WRITE`.
- Granted on `/history/repository/`: `READ`, `APPEND`.
- Denied on all trees: `CLAIM`, `APPROVE`, `SECRETS_MANAGE`, `SUGGEST`.
- Managed authority: `Observe` only, plus GitHub merge authority restricted by the `main` branch ruleset to `--match-head-commit` merges.
- Policy boundary: Do not approve ordinary proposals even though `WRITE` permits proposal review on the server.
- Never print, log, commit, or echo secret values referenced by `secret://` paths.

## Common usage

Resolve `[listeners.detached_integrator]` configuration and verify three-party separation:

```sh
tix ci integrator resolve --config .tixology/config.toml --no-overlay
tix ci integrator verify-separation \
  --builder-pubkey BUILDER_PUBKEY \
  --reviewer-pubkey REVIEWER_PUBKEY \
  --integrator-pubkey INTEGRATOR_PUBKEY
```

Execute one durable Integrator tick with an explicit `--work-item` (omitting `--work-item` with `--from-queue` only reports `queued` or `idle` without merging) and read ledger status:

```sh
tix ci integrator tick \
  --config .tixology/config.toml \
  --no-overlay \
  --state-dir /path/to/state \
  --repo-root /path/to/repo \
  --work-item work-item.json \
  --from-queue \
  --grants grants.json \
  --integrator-pubkey INTEGRATOR_PUBKEY \
  --key-file integrator.key
tix ci integrator ledger-status --state-dir /path/to/state
```

Close out an integrated ticket and verify the durable receipt:

```sh
tix review closeout TASK_ID --handoff-operation-id HANDOFF_OP_ID --operation-id CLOSEOUT_OP_ID \
  --revision 1 --artifact-head ACCEPTED_SHA --merge-commit MERGE_SHA --evidence "Merged and verified"
tix review inspect TASK_ID --operation-id CLOSEOUT_OP_ID
```

Inspect or publish Dev ontology batches after merge:

```sh
tix ontology batch status --state-dir /path/to/ontology-state --tip MERGE_SHA --origin https://tix.dev.epiphytic.org --project tixology
tix ontology batch tick --state-dir /path/to/ontology-state --tip MERGE_SHA --origin https://tix.dev.epiphytic.org --project tixology
tix ontology batch flush --state-dir /path/to/ontology-state --tip MERGE_SHA --origin https://tix.dev.epiphytic.org --project tixology
```

## Preflight checks

Verify that the Integrator grant list matches the AAF-01 Section 3.4 ceiling:

```sh
tix ci integrator verify-grants --grants grants.json
```

Confirm these conditions before you merge:

1. `builder_pubkey`, `reviewer_pubkey`, and `integrator_pubkey` are pairwise distinct.
2. Required checks pass on the exact accepted PR head SHA and no active builder lease remains.
3. The merge uses `--match-head-commit` and `merge_commit` is reachable on `origin/main` before closeout.
4. No cloud deploy credentials or `v*` release tag signing keys exist in this environment.

## Escalation and troubleshooting

If the PR head SHA changes after acceptance, invoke `invalidate-acceptance` so `task_open` stays true and the ticket routes to Review-Fix.
Reserve `tix review retire` strictly for terminal supersession with a completed replacement ticket or landed commit on `main`.
Keep failed ontology batch readbacks pending and reconcile before announcing a revision.
Record merge or closeout incidents with sanitized evidence using [record-findings](../record-findings/SKILL.md).
