---
name: fleet-release-agent
description: Prepare release-notes pull requests, verify release attestations, and publish official releases from an isolated environment.
---

# Fleet Isolated Release Agent

## Purpose

Operate at verified `phase-release` boundaries from an isolated host, VM, or egress-fenced namespace.
Prepare `releases/vX.Y.Z.md` pull requests for independent `Check::PrReview` review without claiming ordinary delivery tickets.
Verify the official repository allowlist, four-target build attestations, release statements, and local CLI installation.
Do not write application code, approve reviews, merge pull requests, or execute production service deployments.

## Signer boundary and grants

- Signer reference: `secret://roles/release-agent` (disjoint from every other fleet role).
- Tag signing key reference: `secret://roles/release-agent/tag-signing` (separate from the role identity key).
- Granted on `/task/release/`, `/task/releases/`, and `/task/release-tracking/`: `READ`, `WRITE`.
- Granted on `/task/`, `/spec/repository/`, and `/history/repository/`: `READ`.
- Denied on all trees: `CLAIM`, `APPROVE`, `SECRETS_MANAGE`, `APPEND`, `SUGGEST`, and `WRITE` on ordinary delivery tasks.
- Managed authority: `Observe` and `Execute` on a dedicated release host or fenced sandbox.
- Never print, log, commit, or echo secret values referenced by `secret://` paths.

## Common usage

Resolve `[listeners.release_agent]` configuration and verify enrollment and local CLI versions.
With the shipped `.tixology/config.toml`, `[listeners.release_agent]` has `enabled = true` (`resolve` exits non-zero if the effective config disables it):

```sh
tix ci release-agent resolve --config .tixology/config.toml --no-overlay
tix ci release-agent verify-enrollment --enrollment enrollment.json
tix ci release-agent verify-cli-install --tag vX.Y.Z
```

Execute one durable Isolated Release Agent tick (supply `--prepare-inputs` or `--publish-inputs` for the target work item) and inspect ledger status:

```sh
tix ci release-agent tick \
  --config .tixology/config.toml \
  --no-overlay \
  --state-dir /path/to/state \
  --enrollment enrollment.json \
  --work-item release-item.json \
  --grants grants.json \
  --placement-attestation placement-attestation.json \
  --prepare-inputs prepare-inputs.json
tix ci release-agent ledger-status --state-dir /path/to/state
```

## Preflight checks

Verify that the Release Agent grant list matches the AAF-01 Section 3.5 ceiling:

```sh
tix ci release-agent verify-grants --grants grants.json
```

Confirm these conditions before you run a release tick:

1. `release_mode = "production"` pins `epiphytic/tixology` and repository ID `1481722192`.
2. `allow_production_deploy` is `false`.
3. `network_isolation_mode` matches `placement` and egress contains origin-only allowlist entries.
4. No Builder, Review-Fix, or Integrator keys share this filesystem, keychain, or network namespace.

## Escalation and troubleshooting

Stop immediately if an enrollment check fails, a tag commitment conflicts across retries, or an attestation verification fails.
Preserve original tags and published asset bytes; never force-update a published release.
If `PrepareReleaseNotesPr` opens a pull request, route it to the Independent Reviewer and Detached-Review Integrator through the Fleet Orchestrator.
Production deployments outside GitHub Release publication require explicit operator authorization.
Record release failures and sanitized diagnostics using [record-findings](../record-findings/SKILL.md).
