# Phase release preparation and preview conversion (MCI-08)

This document describes the Tix CI conversion for
`.github/workflows/prepare-release.yml` and
`.github/workflows/release-preview.yml`. GitHub remains the repository and pull
request destination. Live GitHub Actions workflows remain authoritative until
the MCI-12 cutover.

## Privilege separation

The conversion splits each workflow into two parts:

1. **Offline container checks**: Locked profiles created by
   `docs/ci-migration/prepare_profile.py` run
   `.github/scripts/tix_release_prepare.py self-check` inside the digest-pinned
   `ghcr.io/epiphytic/tixology-ci` image with no network access and no
   credentials.
2. **Trusted host adapters**: Operator-owned host processes run the `prepare`,
   `admit-preview`, `supersede-preview`, and `report-preview` subcommands
   outside the guest container. Guest containers never receive GitHub tokens,
   webhook secrets, or signing credentials.

## Review-only conversion and verification

Run the offline tests and verify the generated conversion directory outside the
repository:

```sh
python3 -B -m unittest discover -s docs/ci-migration -p test_prepare_preview.py
python3 -B docs/ci-migration/prepare_profile.py --out "$WORK/policy.json"
python3 -B .agents/skills/actions-to-tix/scripts/convert.py . \
  --policy "$WORK/policy.json" --out "$WORK/candidate"
```

Keep `$WORK` outside the repository. Repeat the `convert.py` command with
`--verify "$APPROVED"` to confirm that all generated files match the reviewed
digest.

`docs/ci-migration/prepare_profile.py` maps every review obligation emitted by
`convert.py` for both workflows in `OBLIGATIONS`. Each generated profile sets
`network` to `none`, pins the CI image by SHA-256 digest, and uses a 600-second
check timeout.

## Offline subcommands

- `self-check --mode prepare`: Verifies version calculation, notes generation,
  and PR metadata against the pinned `v1.36.0` fixture.
- `self-check --mode preview`: Verifies release-notes path filtering and
  offline preview validation against the reconstructed `v1.36.0` PR head.
- `compute-notes --repo REPO --base SHA --releases FILE [--repo-dir DIR]`:
  Computes the next semantic version, release notes, branch name
  (`release/vX.Y.Z`), and `gh pr create` command from a JSON releases export.
- `verify-preview --repo REPO --base SHA --tip SHA --pull FILE --releases FILE [--live-main SHA] [--repo-dir DIR]`:
  Validates an open same-repository PR targeting `main`, checks the
  `phase-release` label, rejects renamed or unapproved changed files, verifies
  exact notes bytes, and rejects stale `base` when `--live-main` differs.

`compute_tree_sha` computes the Git blob and tree object IDs in a temporary
`GIT_OBJECT_DIRECTORY` and `GIT_INDEX_FILE`. It does not write into the source
repository.

## Trusted host adapter state

Each host adapter requires a private local directory with mode `0700` and
regular files with mode `0600`. The adapter locks the directory with `flock`
and rejects duplicate JSON keys.

| Subcommand | Required `0600` files in `STATE` |
| --- | --- |
| `prepare` | `prepare.json`, `github.token` |
| `admit-preview` | `admission.json`, `plan.json`, `hook.key`, `github.token` |
| `supersede-preview` | `admission.json`, `plan.json`, `github.token` |
| `report-preview` | `pin.json`, `trust.json`, `github.token` |

### `prepare`

`prepare.json` must contain `repository`, `repository_id`, `base`,
`ref` (`"refs/heads/main"`), `expires_at` (UTC Unix seconds), and optional
boolean `create_pr` (default `false`).

Before writing to GitHub, the adapter performs these checks:

1. Verify that `pin["ref"]` is `refs/heads/main` and `pin["expires_at"]` is in
   the future.
2. Verify that live `refs/heads/main` matches `base`.
3. Reject existing `refs/tags/vX.Y.Z` refs and existing draft, prerelease, or
   stable GitHub releases for the computed tag.
4. Reconcile any existing `refs/heads/release/vX.Y.Z` branch by checking that
   its commit has single parent `base`, exact computed tree SHA, and exact
   commit message.

When the branch does not exist, the adapter writes an `fsync`ed reservation
marker (`branch-<digest>`) before creating objects and creating the branch
without force. If the reply is lost, retry `prepare` with the same `STATE`
directory to reconcile the existing branch. If a reservation marker exists and
the remote branch is absent, the adapter stops without creating a second
branch.

When `create_pr` is `true`, the adapter reconciles open PRs for the branch,
writes a `pr-<digest>` marker before creating a PR, ensures the `phase-release`
label, and refuses multiple open PRs or stale PR bases. The GitHub API client
refuses all `POST` requests to `releases` and all `POST` requests to
`git/refs` that do not match `refs/heads/release/vMAJOR.MINOR.PATCH`.

### `admit-preview`

`admit-preview` consumes one `X-Hub-Signature-256` line, a single LF, and the
raw webhook body on standard input. It accepts the six `release-preview.yml` PR
actions: `opened`, `reopened`, `synchronize`, `labeled`, `unlabeled`, and
`ready_for_review`.

`admission.json` uses the same fields as `tix_event.py` plus boolean
`has_phase_release_label`. If no changed PR file matches `releases/v*.md`, the
adapter returns `{"reason": "no_release_notes_path", "status": "skipped"}`
without calling Tix. Otherwise it verifies the commit tree, live PR state,
`main` tip, and `phase-release` label presence before submitting a request with
operation key `preview-v1-<digest>`. Duplicate deliveries return the same
request ID. Label changes on the same head SHA produce a different operation
key.

### `supersede-preview`

`supersede-preview` supersedes a stale preview request when the PR closes,
moves to another head, base, or target branch, or changes its `phase-release`
label state. After a lost reply, the adapter re-inspects dispatch state before
returning. Replay returns the same cancelled run IDs without issuing another
`supersede` request.

### `report-preview`

`report-preview` verifies the signed Tix command attempt and posts one neutral
GitHub check run named `Tix shadow preview <hash24>`. It checks the live PR,
live `main` tip, and commit tree before creating the check. It writes a
`preview-<digest>` reservation marker before `POST` and reconciles existing
checks by `GET` on retry.

## Parity limits

- Offline profiles execute `self-check` with pinned fixtures. Production cutover
  requires MCI-11 side-by-side drills and MCI-12 approval.
- Live GitHub Actions workflows stay unchanged until MCI-12.
