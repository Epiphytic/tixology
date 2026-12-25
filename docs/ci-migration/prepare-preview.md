# Phase release preparation and preview conversion (MCI-08)

This document describes the Tix CI conversion for
`.github/workflows/prepare-release.yml` and
`.github/workflows/release-preview.yml`. GitHub remains the repository and pull
request destination. Live GitHub Actions workflows remain authoritative until
the MCI-12 cutover.

## Privilege separation

The conversion splits each workflow into two parts:

1. **Offline container checks**: Locked profiles created by
   `tix ci migration prepare-profile` runs
   `.github/scripts/tix_release_prepare.py self-check` inside the digest-pinned
   `ghcr.io/epiphytic/tixology-ci` image with no network access and no
   credentials.
2. **Trusted host adapters**: Operator-owned host processes run the `prepare`,
   `admit-preview`, `supersede-preview`, and `report-preview` subcommands
   outside the guest container. Guest containers never receive GitHub tokens,
   webhook secrets, or signing credentials.

## Review-only conversion and verification

Run the offline tests and verify the generated conversion directory outside the
repository (requires a built `tix` via `TIXOLOGY_TEST_TIX_BIN` or `CARGO_TARGET_DIR`; see [README.md](README.md#ci-migration-source-contract-mci-01)):

```sh
python3 -B -m unittest discover -s docs/ci-migration -p test_prepare_preview.py
tix ci migration prepare-profile --out "$WORK/policy.json"
tix ci convert . \
  --policy "$WORK/policy.json" --out "$WORK/candidate"
```

Keep `$WORK` outside the repository. Repeat the `tix ci convert` command with
`--verify "$APPROVED"` to confirm that all generated files match the reviewed
digest.

`tix ci migration prepare-profile` maps every review obligation emitted by
`tix ci convert` for both workflows in `OBLIGATIONS`. Each generated profile sets
`network` to `none`, pins the CI image by SHA-256 digest, declares both
`python3` (`3.12.3`) and `git` (`2.43.0`), includes
`.github/scripts/fixtures/phase-v1.36.0.bundle` as a declared fixture, and uses
a 600-second check timeout. The `release-preview` check argv passes
`--phase-release-label true`.

## Offline subcommands

- `self-check --mode prepare`: Clones the declared `phase-v1.36.0.bundle`
  fixture into a temporary directory via `git clone --quiet` (no host `.git`
  required) and verifies version calculation, notes generation, and PR metadata
  against the pinned `v1.36.0` JSON evidence.
- `self-check --mode preview [--phase-release-label {true,false}]`: Clones the
  declared `phase-v1.36.0.bundle` fixture into a temporary directory via
  `git clone --quiet`, verifies release-notes path filtering, reconstructs the
  archived `v1.36.0` PR head in a scratch object directory, and runs offline
  preview validation. When `--phase-release-label` is supplied, it must match
  the fixture's `phase-release` label state.
- `compute-notes --repo REPO --base SHA --releases FILE [--repo-dir DIR]`:
  Computes the next semantic version, release notes, branch name
  (`release/vX.Y.Z`), and `gh pr create` command from a JSON releases export.
- `verify-preview --repo REPO --base SHA --tip SHA --pull FILE --releases FILE [--live-main SHA] [--repo-dir DIR]`:
  Validates an open same-repository PR targeting `main`, checks the
  `phase-release` label, diffs with `--no-renames` (matching `phase.py`, so
  renamed `docs/ontology/*.ttl` files are accepted while any non-ontology path
  is rejected), requires `releases/vX.Y.Z.md` to be a regular `100644` blob
  (rejecting `120000` symlinks), verifies exact notes bytes, and rejects stale
  `base` when `--live-main` differs.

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

1. Verify that `pin["ref"]` is `refs/heads/main`, `pin["expires_at"]` is in
   the future, and live GitHub repository metadata matches `pin["repository"]`
   and `pin["repository_id"]`.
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
writes a `pr-<digest>` marker before creating a PR with an empty body (`""`,
matching `gh pr create --fill` so commit titles cannot trigger `@mention` or
issue-closing side effects), ensures the `phase-release` label, and refuses
multiple open PRs or stale PR bases. The GitHub API client enforces an explicit
`POST` allowlist (`git/blobs`, `git/trees`, `git/commits`, `git/refs` matching
`refs/heads/release/vMAJOR.MINOR.PATCH`, `pulls`, `issues/<n>/labels`, and
`check-runs`).

### `admit-preview`

`admit-preview` consumes one `X-Hub-Signature-256` line, a single LF, and the
raw webhook body on standard input. It accepts the six `release-preview.yml` PR
actions: `opened`, `reopened`, `synchronize`, `labeled`, `unlabeled`, and
`ready_for_review`.

`admission.json` uses the same fields as `tix_event.py` plus boolean
`has_phase_release_label`. Every approved check in `plan.json` must bind
`--phase-release-label` to `true` or `false` matching `has_phase_release_label`,
so changing the label requires a distinct plan digest and produces a distinct
server-computed `request_id` (not just a different operation key). If no
changed PR file matches `releases/v*.md`, the adapter returns
`{"reason": "no_release_notes_path", "status": "skipped"}` without calling Tix.
Otherwise it verifies the commit tree, live PR state, `main` tip, and
`phase-release` label presence before submitting a request with operation key
`preview-v1-<digest>`. Duplicate deliveries return the same request ID.

### `supersede-preview`

`supersede-preview` supersedes a stale preview request when the PR closes,
moves to another head, base, or target branch, or changes its `phase-release`
label state. Because `request_id` is bound to the label-specific plan, an old
label pin cannot supersede a request created for the new label state. After a
lost reply, the adapter re-inspects dispatch state before returning. Replay
returns the same cancelled run IDs without issuing another `supersede` request.

### `report-preview`

`report-preview` verifies the signed Tix command attempt, runs
`validate_preview_offline` on the host (`--repo-dir`) against the live PR, base
SHA, live `main` tip, and fetched GitHub releases, and posts one neutral GitHub
check run named `Tix shadow preview <hash24>`. Any live PR validation failure
(tampered notes, extra files, wrong head ref, or missing `phase-release` label)
is folded into `outcome = "failed"` so the check title is
`"Shadow preview failed"` even if the offline guest check passed. It writes a
`preview-<digest>` reservation marker before `POST` and reconciles existing
checks by `GET` on retry.

## Parity limits

- Offline guest profiles execute `self-check` by cloning the declared
  `phase-v1.36.0.bundle` fixture with no host `.git` or credentials. Live PR
  validation runs on the trusted host in `report-preview` and `verify-preview`.
  Production cutover requires MCI-11 side-by-side drills and MCI-12 approval.
- Live GitHub Actions workflows stay unchanged until MCI-12.
