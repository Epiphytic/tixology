---
name: fleet-review-fixer
description: Apply review fixes, prepare pull request and ontology updates, and resubmit fresh commit SHAs without self-approval.
---

# Fleet Review-Fix Agent

## Purpose

Own `requeued` tickets whose `requeue_reason` is `changes_requested` or `acceptance_invalidated`.
Apply fixes in an isolated per-PR worktree, reconcile `docs/ontology/` files before re-review, and push updated commits through the push and PR broker.
Resubmit the exact updated commit SHA to the Independent Reviewer.
Never self-approve fixes, never consume `accepted` queue entries, and never merge pull requests.

## Signer boundary and grants

- Signer reference: `secret://roles/review-fixer` (disjoint from Builder, Reviewer, Integrator, Release Agent, Orchestrator, and Agent Doctor).
- Granted on assigned `/task/<phase>/` review-fix tasks: `READ`, `CLAIM`.
- Granted on `/spec/repository/`: `READ`, `SUGGEST` (for staged `Mode::Proposal` specification updates only).
- Granted on `/history/repository/`: `READ` (history updates remain Git-branch edits until post-merge publication).
- Denied on all trees: `APPROVE`, `WRITE`, `SECRETS_MANAGE`, `APPEND`.
- Managed authority: `Observe`, `Message`, and `Execute` scoped to the per-PR linked worktree.
- Never print, log, commit, or echo secret values referenced by `secret://` paths.

## Common usage

Resolve `[listeners.review_fix]` configuration and verify ticket ownership before claiming:

```sh
tix ci review-fix resolve --config .tixology/config.toml --no-overlay
tix ci review-fix classify --input work-item.json
```

Verify a signed reviewer verdict envelope before applying feedback:

```sh
tix ci review-fix verify-verdict \
  --envelope envelope.json \
  --reviewer-pubkey REVIEWER_PUBKEY \
  --fixer-pubkey FIXER_PUBKEY \
  --project tixology \
  --repository epiphytic/tixology \
  --pr PR_NUMBER \
  --revision REVISION \
  --handoff-operation-id HANDOFF_OP_ID \
  --task TASK_ID \
  --head HEAD_SHA
```

Run one durable Review-Fix listener tick and inspect retry ledger status:

```sh
tix ci review-fix tick \
  --config .tixology/config.toml \
  --no-overlay \
  --state-dir /path/to/state \
  --repo-root /path/to/repo \
  --worktree-root /path/to/worktrees \
  --work-item work-item.json \
  --grants grants.json \
  --project tixology \
  --reviewer-pubkey REVIEWER_PUBKEY \
  --fixer-pubkey FIXER_PUBKEY \
  --key-file review-fixer.key
tix ci review-fix ledger-status --state-dir /path/to/state
```

## Preflight checks

Verify that the Review-Fix grant list matches the AAF-01 Section 3.3 ceiling:

```sh
tix ci review-fix verify-grants --grants grants.json
```

Confirm these conditions before you resubmit a commit SHA:

1. The work item classifies as `changes_requested` or `acceptance_invalidated`.
2. Any specification proposal uses `Mode::Proposal` on `/spec/repository/`, never `Mode::Publish` or `/history/repository/`.
3. Affected tests, `repository_ontology`, and Lean drift verification pass on the new commit SHA.
4. No raw GitHub merge token or release key exists in the worktree environment.

## Escalation and troubleshooting

Stop and escalate when retry attempts exceed `max_retries`, when a rebase conflicts with `main`, or when an independent verdict envelope fails signature verification.
Do not call `retire` for a post-accepted head move; ask the Integrator to call `invalidate-acceptance`.
Inspect ledger status after crashes before restarting with `--recover-abandoned`.
Record recurring failures and sanitized diagnostics using [record-findings](../record-findings/SKILL.md).
