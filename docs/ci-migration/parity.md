# Conversion coverage, parity drills, and rollback runbook (MCI-11)

GitHub Actions remains authoritative until MCI-12 cutover. This document records
side-by-side conversion coverage for all eight original workflows, failure and
recovery drills, sample repository verification, discrepancies and resolutions,
and the tested zero-gap rollback runbook.

Nothing in this change modifies `.github/workflows/*.yml`, `.github/actions/*`,
or `.github/scripts/publish.sh`, and nothing enables native dispatch or
production publication.

## Eight-workflow conversion coverage

Run `docs/ci-migration/parity.py verify-all-workflows` from the repository root
to convert all eight original workflows (plus the transitive
`.github/actions/rust-cache/action.yml` composite action, excluding
`tix-shadow.yml`) with `.agents/skills/actions-to-tix/scripts/convert.py`.

On base revision `d32ae164d190a91f550e48920e3b42237d32cb43`:

- `active`: `false` (review-only bundle, validated by `tix workflow validate`)
- `source`: `675663b4ecca34d0a831f4855f18b1c5b149efc1a457944d6bcfaf00ff7490dd`
- `digest`: `0522fdb637e79f54c46e1116ad694e377ed77cf6acc8a15d1f255cf739710b78`
- `converter`: `6a3c4ea2a6788b176c44d0edd8bb89de41f5873ea05931baeb05e0fda6bcec46`
- `renderer`: `5abea488344ad5ed820fd725995cb1472de44e03c5ac0dbc215274e78dd974bb`
- Graph counts: `9` files, `16` job definitions, `33` rows (`3` reusable calls,
  `7` rendered executable rows, `23` missing executable rows)
- Wave ordering: valid (all callees and `needs` ordered before callers)
- Idempotence and tamper rejection: verified on `admission.json` and a rendered
  lock file; zero lock directories exist for any missing row

| Row partition | Owner | Count | Status |
| --- | --- | ---: | --- |
| `j0r0`, `j0r1`, `j1r0` (`ci-images/build` amd64/arm64, `macos-file-events/qualify`) | MCI-06 | 3 | Rendered (`image-builder`, `host`) |
| `j6r0`, `j10r0` (`prepare-release/prepare`, `release-preview/preview`) | MCI-08 | 2 | Rendered (`container`, `network: none`) |
| `j11r0`, `j14r0` (`release/select`, `release/publish`) | MCI-09 | 2 | Rendered (`container`, `network: none`) |
| `phase-checks/release-checks`, `phase-checks/workflow-handoffs`, `release/checks` | MCI-07 / MCI-09 | 3 | Reusable call boundaries |
| `rdf-preflight` Darwin × 2, `codex-native` × 3 | MCI-07 | 5 | Missing (`missing_macos_native`) |
| `smoke`, `install`, `handoffs` | MCI-07 | 3 | Missing (`missing_driver`) |
| `rdf-preflight` Linux × 2 | MCI-07 | 2 | Missing (`missing_prebuilt_image`) |
| `quality/unit-tests` | MCI-07 | 1 | Missing (`missing_container_options_and_history`) |
| Remaining Linux `quality/*` rows | MCI-07 | 8 | Missing (`missing_workspace_input_snapshot`) |
| `release/build` targets × 4 | MCI-09 | 4 | Missing (prebuilt image/native macOS/workspace snapshot) |

## Side-by-side parity matrix

`docs/ci-migration/parity.py evaluate-side-by-side` compares the original YAML
definitions against the converted `admission.json` and adapter rules across
`13` representative events (`104` workflow-event comparisons, `0` mismatches):

- **Triggers and filters**: internal PRs touching Rust/CI files, internal PRs
  touching docs only, untrusted fork PRs touching workflows and release notes,
  release-notes PRs (`opened`, `labeled`, `unlabeled`, `ready_for_review`,
  ignored `closed`), pushes to `main` touching Dockerfile or `releases/v*.md`,
  pushes to non-`main` branches, and `workflow_dispatch` on `main` versus
  non-`main`.
- **Privilege boundaries**: read-only workflows declare zero write scopes;
  `ci-images.yml` (`packages: write`), `prepare-release.yml`
  (`contents: write`), and `release.yml` (`contents`, `id-token`,
  `attestations` write) enforce `shadow_isolation: true`. No guest container
  receives GitHub tokens, webhook secrets, or signing credentials.
- **Artifacts and required checks**: quality jobs retain
  `phase-<suite>-<attempt>` (`suite.log`, `result.md`) for 30 days; release
  publication carries the four binaries, `tix-agent-turn.zip`, and
  `statement.json` (plus optional `tix-macos-developer-id.zip`). Shadow check
  names start with `Tix shadow / ` and remain disjoint from authoritative
  GitHub Actions check runs and `protected_contexts`.

## Failure and recovery drill results

`docs/ci-migration/test_parity.py` and `qa/ci_migration_parity_hosts.py`
exercise all six required drill categories:

| Drill category | Exercised adapters and assertions | Result |
| --- | --- | --- |
| Untrusted PRs | `tix_event.admit`, `tix_release_prepare.admit_preview`, and live SQLite/`workerd` hosts refuse fork PRs with zero Tix submissions | Passed |
| Failed checks | `tix_shadow_gate.publish_gate` posts neutral `Shadow gate failed` and reports optional failure count (`1 optional failed`); `images.run_image_matrix` preserves `always` cleanup on failure | Passed |
| Reruns | `images.run_image_matrix` rejects stale `recipe_sha256` on selective rerun; `tix_shadow_gate` refuses publication while `retry_authorized` is set; `tix_release_publish.publish_release` stays idempotent on already-published retry | Passed |
| Duplicate delivery | `tix_event.admit` and live hosts return identical `request_id` on replay; `prepare_release` reconciles reservation markers with zero duplicate branches | Passed |
| Stale heads | `tix_event.admit` raises `AwaitingPlan` when PR head moves; `supersede_stale` records durable `superseded_at` on SQLite and `workerd`; `tix_shadow_gate` refuses superseded requests with zero GitHub writes; resubmission raises `Superseded` | Passed |
| Interrupted publication | `prepare_release` recovers after lost `git/refs` reply; `publish_release` recovers from `interrupt_after="upload:2"`, uploads only missing assets (6 total, zero duplicates), preserves the signed tag, and verifies `setup.sh` install of `tix` and `tixology` | Passed |

## Sample repository verification

`docs/ci-migration/parity.py verify-sample-repo` creates a separate
multi-workflow repository outside this checkout (`ci.yml`, `reusable-lint.yml`,
`.github/actions/setup-env/action.yml`, and `release-sample.yml`). It exercises
`push` branches-only filters, `pull_request` branch/path/type filters with
`same_repo_only`, dynamic concurrency, matrix `exclude`/`include`, a reusable
workflow call, a composite action, a `container` profile, an `image-builder`
shadow profile, `self-hosted-runner`, `fail-fast-false`, and `always-cleanup`
diagnostics, and zero canary scalar leakage.

- `source_v1`: `9d76411fad816fee288a2a116317d2c4707f9b9f2c00d0af7503c1079e65f0e1`
- `source_v2`: `814f67c968533c0a8797bfb9b04756570e622a2a6dfb662f1786e5fbcbeca2ce`
- `digest_v1`: `75ec2bb5f1f35e9cd727e627ff67d3b23f83e2464fe70534bc552e0d59531832`
- Rendered profiles: `j1r0`, `j1r1`, `j1r2`, `j1r3`, `j2r0`, `j3r0` (`missing: []`)
- Rollback `v2 -> v1`: verified against `digest_v1`; tampered `admission.json`
  rejected

## Discrepancies and resolutions

| Item | Finding | Resolution |
| --- | --- | --- |
| `actions-to-tix` `admission.json` | Schema rejected `pull_request` filters, partial `push` filters (`branches` only), and nullable `ref_guard`. | Extended `convert.py` `render_admission()` and `SKILL.md` to validate optional `pull_request` (`branches`, `paths`, `types`, `same_repo_only`), subset `push` keys, and nullable `ref_guard`. Covered by `test_convert.py`. |
| `actions-to-tix` concurrency diagnostic | Dynamic `concurrency.cancel-in-progress` expressions emitted no fixed review tag. | Added fixed tag `dynamic-concurrency` in `convert.py` `_review_concurrency()` without leaking source scalars. Covered by `test_convert.py`. |
| MCI-08 advisory #1 (`tix_release_prepare.py`) | `report_preview` could post a permanent `"Shadow preview failed"` check run when `--repo-dir` was shallow or lacked base, head, or published stable release tags. | Added `LocalRepoIncomplete` and `_verify_local_repo_objects()` in `report_preview()` before `verify()`, reservation, or `POST check-runs`. Distinguish exit code `1` (non-ancestor `Refused`) from other `git merge-base` errors (`LocalRepoIncomplete`). Covered by `test_prepare_preview.py`. |
| `images.evaluate_trigger` path match | `images.evaluate_trigger()` uses exact membership for `push.paths`, which fits `ci-images.yml` but not glob `releases/v*.md` in `release.yml`. | `parity.py` evaluates `push.paths` with glob matching (`_match_path`) for side-by-side parity while retaining `images.evaluate_trigger()` for exact-path workflows. |
| Sample `release-sample.yml` YAML | A `strategy:` mapping with `fail-fast: false` and no `matrix:` key is flagged `unsupported-matrix` by `convert.py`. | Added explicit `matrix: {arch: [amd64]}` to the sample fixture; `convert.py` behavior stays fail-closed. |
| 23 unrendered workflow rows | 19 MCI-07 rows and 4 MCI-09 `release/build` rows lack native macOS runners, self-contained drivers, prebuilt Ubuntu 22.04 Rust images, `tmpfs`/full-history config, or workspace input snapshots. | Kept explicitly in `missing` with categorized blocking reasons and zero unrunnable locks. These remain cutover prerequisites before MCI-12. |

## Tested zero-gap rollback runbook

Before MCI-12 cutover, record named on-call holders for the **repository
administrator** (event delivery and branch protection) and the **release
operator** (single-publisher lock and asset reconciliation).

Execute these steps in order within the 15-minute recovery target when a wrong
verdict, privilege leak, missing receipt, digest mismatch, or failed gate
occurs:

1. **Freeze native dispatch and publishing** (`freeze_native`). Stop new Tix CI
   requests and publication writes immediately.
2. **Drain or revoke active leases** (`drain_or_revoke_leases`). Wait for or
   revoke all active leases and confirm the old native writer stopped.
3. **Reconcile outstanding writes by SHA and tag** (`reconcile_writes`). Check
   remote Git refs, draft/published releases, and local reservation markers. If
   any state is ambiguous, keep writes frozen and escalate
   (`RollbackEscalationRequired`). Do not transfer the lock.
4. **Restore frozen GitHub Actions workflows** (`restore_actions_workflows`).
   Compare every restored workflow file SHA-256 against the pre-cutover baseline.
   Stop on any digest mismatch.
5. **Add original Actions required checks** (`add_original_required_checks`).
   Keep the native required check active during overlap so the required check
   count never drops to zero.
6. **Validate original GitHub App checks** (`validate_original_app_checks`).
   Confirm expected App ID, check names, and passing status on the candidate
   commit.
7. **Retire the native required check** (`retire_native_required_check`). Only
   proceed after steps 5 and 6 pass.
8. **Transfer the single-publisher lock** (`transfer_publisher_lock`). Move
   ownership to `github-actions` only when native writes are frozen, active
   leases equal zero, the old writer stop is proven, and reconciliation is
   unambiguous.
9. **Resume only missing release work** (`resume_missing_release_work`). Keep
   the existing tag and asset bytes unchanged. Upload only missing assets.
10. **Verify installation** (`verify_install`). Confirm `tix` and `tixology`
    install and match expected versions.

For conversion bundle rollback (`v2 -> v1`), restore the previous frozen source
tree, converter, renderer, and policy, then run `convert.py --verify` against
the recorded `v1` approval digest.

`parity.py rehearse-rollback` verifies the happy path
(`min_required_checks_seen: 1`, `publisher_lock_holder: "github-actions"`,
`duplicate_publications: 0`, `duplicate_tags: 0`, `install_verified: true`).
`test_parity.py` verifies refusal of protection gaps, unsafe lock transfers,
ambiguous remote state escalation, and tampered workflow SHA-256 digests.

## Measured results and verification commands

Measured on `2026-12-24` on ARM64 macOS `26.6` (disposable local hosts,
synthetic keys, loopback HTTP GitHub Releases endpoint):

| Check | Result |
| --- | --- |
| MCI-06 native macOS check (`images.py qualify-macos --expected-head d32ae164d190a91f550e48920e3b42237d32cb43`) | `passed`, macOS `26.6`, `arm64`, pinned `rustc 1.100.1`, `5/5` trials in `75.752` s |
| Dual-host SQLite (`qa/ci_migration_parity_hosts.py`) | `fork_refusal_and_dup_delivery_ms`: `2227.9` ms, `supersede_and_failed_gate_ms`: `441.9` ms, `interrupted_publish_rollback_install_ms`: `9191.3` ms |
| Dual-host local `workerd` (`qa/ci_migration_parity_hosts.py`) | `fork_refusal_and_dup_delivery_ms`: `206.7` ms, `supersede_and_failed_gate_ms`: `128.2` ms, `interrupted_publish_rollback_install_ms`: `4417.7` ms |

Run these commands from the repository root:

```sh
uv run --no-project --with pyyaml==6.0.3 python3 -B -m unittest discover -s .agents/skills/actions-to-tix/scripts -p 'test_convert.py' -v
uv run --no-project --with pyyaml==6.0.3 --with cryptography==46.0.7 python3 -B -m unittest discover -s docs/ci-migration
PYTHONPATH=.github/scripts uv run --no-project --with pyyaml==6.0.3 python3 -B -m unittest \
  test_workflows test_phase test_release test_release_inputs test_publish test_ci_images \
  test_post_release_codex_adoption test_apple_release
uv run --no-project --with pyyaml==6.0.3 python3 -B docs/ci-migration/parity.py verify-all-workflows
uv run --no-project --with pyyaml==6.0.3 python3 -B docs/ci-migration/parity.py evaluate-side-by-side
uv run --no-project --with pyyaml==6.0.3 python3 -B docs/ci-migration/parity.py verify-sample-repo
uv run --no-project --with pyyaml==6.0.3 python3 -B docs/ci-migration/parity.py rehearse-rollback
uv run --no-project qa/ci_migration_parity_hosts.py
bash qa/installer.sh
cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology
```
