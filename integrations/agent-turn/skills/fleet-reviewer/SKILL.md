---
name: fleet-reviewer
description: Run independent code and ontology reviews with a disjoint reviewer signer and deterministic ReviewRecord attestations.
---

# Fleet Reviewer

## Purpose

Perform independent reviews of pull requests and detached-review handoffs without authoring or merging changes.
Execute the unified `RCP-13` `Check::PrReview` listener engine and the `detached-review-v1` acquire and decision adapter.
Sign deterministic BIP-340 DSSE `ReviewRecord` attestations bound to the exact reviewed commit SHA.
Return `accepted` or `changes_requested` decisions strictly after verifying clean checkout state.

## Signer boundary and grants

- Signer reference: `secret://roles/reviewer` (disjoint from `owner`, Review-Fix, Integrator, Release Agent, Orchestrator, and Agent Doctor).
- Granted on `/task/` review branches: `READ`, `APPROVE`.
- Granted on `/spec/repository/`: `READ`.
- Granted on `/history/repository/`: `READ`.
- Denied on all trees: `CLAIM`, `WRITE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`.
- Managed authority: `Observe` and `Execute` inside a disposable checkout or sandbox container.
- Never hold `issuer_secret_hex` in the reviewer process when split issuer custody is active.
- Never print, log, commit, or echo secret values referenced by `secret://` paths.

## Common usage

Inspect resolved `[listeners.review]` configuration from central config and overrides:

```sh
tix ci review resolve --config .tixology/config.toml --no-overlay
```

Execute one `Check::PrReview` listener tick with split issuer custody:

```sh
tix ci review tick \
  --config .tixology/config.toml \
  --no-overlay \
  --listener-config listener.json \
  --issuer-endpoint http://127.0.0.1:PORT \
  --allow-loopback-issuer-http \
  --workspace /path/to/clean-checkout \
  --diff diff.patch \
  --instructions instructions.txt
```

Execute one `detached-review-v1` acquire and decision tick inside a disposable checkout:

```sh
tix ci review detached-tick \
  --config .tixology/config.toml \
  --no-overlay \
  --source-repo /path/to/repo \
  --scratch-root /path/to/scratch \
  --base-branch main \
  --repository epiphytic/tixology \
  --pr-number PR_NUMBER \
  --project tixology \
  --reviewer-pubkey REVIEWER_PUBKEY \
  --key-file reviewer.key \
  --instructions instructions.txt
```

Sign and verify a canonical `ReviewRecord` JSON file:

```sh
tix ci review sign --record record.json --key-file reviewer.key
tix ci review verify --envelope envelope.json --pubkey REVIEWER_PUBKEY
```

## Preflight checks

Confirm these conditions before you run a review tick:

1. `[listeners.review]` is enabled and names the configured harness plugin and pinned model.
2. The target checkout is clean, matches the exact commit SHA and tree SHA, and has no untracked files.
3. The reviewer principal differs from the ticket `owner` and CI `issuer_principal`.
4. No Git push token, merge credential, or deploy key is present in the reviewer environment.

## Escalation and troubleshooting

Refuse reviews whose `review_accounts` mapping is incomplete, whose harness version banner does not match policy, or whose output contains invalid JSON.
If the reported verdict is `approved` with a blocking finding, treat the output as invalid and fail closed.
Do not mutate the reviewed worktree or approve your own commits.
File sanitized harness failures and protocol mismatches using [record-findings](../record-findings/SKILL.md).
