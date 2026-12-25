# Phase checks, release checks, and workflow handoffs (MCI-07)

GitHub Actions remains authoritative during shadow runs. This conversion maps
`.github/workflows/phase-checks.yml`, `.github/workflows/release-checks.yml`,
`.github/workflows/workflow-handoffs.yml`, and
`.github/actions/rust-cache/action.yml` to reviewed Tix CI plans and a
fail-closed shadow gate. Nothing in this conversion disables existing Actions
workflows or changes required branch protection checks.

## Scope and pool decomposition

The catalog covers three workflows, one composite action, two reusable calls,
six executable jobs, and 19 executable matrix rows across 14 gate IDs
(`pr-smoke`, `lint`, `unit`, `lean`, `conformance-native`,
`conformance-worker`, `preview-native`, `preview-worker`, `parity`, `profile`,
`handoffs`, `install`, `rdf-preflight`, and `codex-native`). Each execution
pool contains at most 32 checks and binds one `(platform, image, container_options)`
combination. Every checkpoint timeout is at most 900 seconds.

| Pool ID | Platform | Image or host | Container options | Checks |
| --- | --- | --- | --- | --- |
| `pr-smoke-linux-arm64` | `linux/arm64` | `tixology-ci` ARM64 digest | None | `smoke` |
| `quality-linux-arm64` | `linux/arm64` | `tixology-ci` ARM64 digest | None | `quality/conformance-native`, `quality/lint`, `quality/preview-native` |
| `quality-unit-tests-linux-arm64-tmpfs` | `linux/arm64` | `tixology-ci` ARM64 digest | `--tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777` | `quality/unit-tests` |
| `phase-linux-amd64` | `linux/amd64` | `tixology-ci` AMD64 digest | None | `quality/conformance-worker`, `quality/lean`, `quality/parity`, `quality/preview-worker`, `quality/profile`, `install`, `handoffs` |
| `rdf-ubuntu2204-linux-amd64` | `linux/amd64` | `ubuntu:22.04` digest | None | `rdf-preflight/x86_64-unknown-linux-gnu` |
| `rdf-ubuntu2204-linux-arm64` | `linux/arm64` | `ubuntu:22.04` digest | None | `rdf-preflight/aarch64-unknown-linux-gnu` |
| `release-darwin-arm64-native` | `darwin/arm64` | Native Apple Silicon host | None | `rdf-preflight/x86_64-apple-darwin`, `rdf-preflight/aarch64-apple-darwin`, `codex-native/0.177.4`, `codex-native/0.178.0`, `codex-native/0.179.0` |

## Explicit boundaries

- The `actions-to-tix` converter renders **0 MCI-07 executable rows**
  (`profiles: {}`, zero unrunnable locks) and keeps **all 19 MCI-07 rows
  explicitly in `missing`** with explicit `conversion_status` and
  `blocking_reasons` on every catalog row (zero rows marked `converted`):
  - **5 `missing_macos_native`**: `rdf-preflight` Apple targets × 2 and
    `codex-native` × 3. Linux containers cannot substitute for native macOS
    execution or Rosetta checks.
  - **3 `missing_driver`**: `smoke`, `install`, and `handoffs`. They require
    reviewed self-contained Python drivers that declare all script inputs,
    preserve `umask 0002`, handle PR diff and environment requirements
    (`CARGO_BUILD_JOBS`, `PYTHONDONTWRITEBYTECODE`, `GIT_CONFIG_VALUE_0`,
    `TIX_RELEASE_VERSION`, `CARGO_TARGET_DIR`, `RUST_MANIFESTS`, `PYTHONPATH`,
    `RUNNER_TEMP`), share build artifacts inside a single check, and explicitly
    review any indirect `bash` or `dbus-run-session` keyring calls.
  - **2 `missing_prebuilt_image`**: Linux `rdf-preflight` × 2. Stock
    `ubuntu:22.04` lacks preinstalled `build-essential` and `rustup`/`rustc`
    `1.100.1` under `network: none` and also lacks a full workspace input
    snapshot.
  - **1 `missing_container_options_and_history`**: `quality/unit-tests`. It
    requires `--tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777`, a private temporary
    `HOME` under `/root`, full `.git` history (`fetch-depth: 0`), a full
    tracked workspace snapshot, and a vendored offline Cargo cache.
  - **8 `missing_workspace_input_snapshot`**: the remaining Linux `quality/*`
    rows (`conformance-worker`, `conformance-native`, `preview-native`, `lint`,
    `preview-worker`, `parity`, `lean`, `profile`). They require a full tracked
    workspace snapshot and vendored offline Cargo cache rather than a minimal
    stub input list.
- Any row ever added to `profiles` in the future is guarded against `python3 -c`
  wrappers, `$VAR`, `${VAR}`, and `$(...)` in argv and verified to stage and
  pass using only its declared `inputs`.
- The `rdf-preflight` Linux jobs use Ubuntu 22.04 (`glibc` 2.35) with
  `ubuntu-apt` and `rustup-dist` fetch references for bootstrap dependencies.
- The `codex-native` rows pin standalone Python `3.12.16` and Codex releases
  `0.177.4`, `0.178.0`, and `0.179.0`. Only `0.179.0` runs
  `qa/codex_hook_marketplace_native.py` with the three hash-pinned wheels. Their
  catalog `checkpoint_requirements` record `TIX_QA_NATIVE_ASSIGNMENT_UPGRADE=1`
  and `PYTHONPATH=qa` (plus `<scratch>/terminal` for `0.179.0`).
- Only `quality/unit-tests` sets `fetch-depth: 0`, mounts `/tmp` as `tmpfs`,
  and uses a private temporary `HOME` under `/root`.
- The `rust-cache` composite action keeps `SCCACHE_CACHE_SIZE=256M` and keys
  each cache by event name, ref, architecture, image digest, suite, and lock
  file hashes.
- The `quality` jobs keep `suite.log`, `result.md`, and the
  `phase-<suite>-<attempt>` artifact for 30 days on both success and failure.
  The `profile` report extracts `^(native|worker) signed .* p95=` lines.
- All steps from `smoke`, `install`, and `handoffs` remain cataloged with
  explicit checkpoints and `checkpoint_requirements` in
  `tix ci migration checks-catalog` (17 checkpoints in `smoke` including conditional
  release-script, agent-turn, and `pr_smoke.py check-rust` steps; 20 checkpoints
  in `install` including umask `0002` agent-turn fixtures, `qa/installer.sh`,
  `cargo install`, release build, `--verify-dep-info`, outside-checkout `tix`
  and `tixology` version checks, native build, `qa/secret-service.sh`, and
  double `tix init`; 14 checkpoints in `handoffs` including
  `qa/ordinary-handoff.sh` and both
  `test_native_pool_observer_restartability.py` runs). Catalog entries record
  direct command argv, `blocking_reasons`, and exact environment requirements
  using `<RUNNER_TEMP>`, `<CARGO_TARGET_DIR>`, and `<GITHUB_WORKSPACE>`
  placeholders rather than unexpanded `$VAR`, `${VAR}`, or `$(...)` literals
  or `python3 -c` wrappers: all 17 `smoke` checkpoints carry job-wide
  `CARGO_BUILD_JOBS=2` and `PYTHONDONTWRITEBYTECODE=1`; the seven `install`
  Python checks that set `PYTHONDONTWRITEBYTECODE=1` record it; `install`
  records `TIX_RELEASE_VERSION=9.8.7` across its entire versioned step
  including `install-cli-init-help`, `install-build-native`, and
  `install-secret-service`; and all 14 `handoffs` checkpoints carry exported
  `CARGO_TARGET_DIR=<RUNNER_TEMP>/handoff-target` and `RUNNER_TEMP`.
- `load_sources` pins the exact SHA-256 digests of the three workflows and
  `rust-cache/action.yml` so step-command, concurrency, permission, or matrix
  edits fail `build_catalog` immediately.
- Catalog `github_check_name` values are canonical labels; live GitHub check
  run names depend on reusable-workflow nesting.

## Check identities and fail-closed shadow delivery

Use `.github/scripts/tix_shadow_gate.py` to aggregate verified pool receipts
and report one neutral check run on GitHub.

1. Give every shadow check a name that starts with `Tix shadow / `.
2. Keep every shadow check name disjoint from all authoritative GitHub Actions
   check names, existing check runs, and branch protection required contexts.
   `gate.json` requires a non-empty `protected_contexts` list, and `main()`
   passes it to `publish_gate()` (and `validate_gate_pin()` / `evaluate_gate()`
   reject empty lists and collisions).
3. Verify the live GitHub pull request or `main` reference and commit tree
   before reading pools and again immediately before posting. Check-run listing
   paginates across all pages (`per_page=100`).
4. Each pool pin requires `project` matching the gate pin, and `verify_pool`
   verifies `project`, `ticket`, `revision`, `request_id`, and `plan_sha256`
   against the server response before trusting receipts, returning the
   server-verified `request_id`.
5. Refuse publication with zero GitHub writes if any pool dispatch is
   `superseded`, has `superseded_at`, targets a different repository, head,
   or tree, contains unlisted or duplicate checks, or reports `blocked` while
   all required checks passed (or `passed` while a required check failed).
6. Refuse publication with zero GitHub writes if any required check is queued,
   leased, running, expired, cancelled, timed out, in `infrastructure_error`,
   marked `retry_authorized`, or lacks a complete verified archive.
7. Report `Shadow gate failed` (with `conclusion: "neutral"`) when any
   upstream dependency is not `passed` or any required check is `failed`. When
   any optional check fails, the summary includes `(<n> optional failed)` so
   optional failures are never hidden as `0 failed`.
   **Note:** upstream dependency status (`upstream_dependencies`) and
   `protected_contexts` come from the operator-reviewed `gate.json` pin and
   are not fetched live from GitHub.
8. Reserve an exclusive marker file in the mode `0700` state directory before
   each POST. Reconcile lost HTTP replies by GET before retrying.
9. Running without `--publish` executes `evaluate_pools` locally so cross-pool
   head, tree, repository, check-set, and dispatch-state mismatches fail closed
   without making GitHub calls.

## Verification commands

Run the offline checks and converter verification from the repository root
(requires a built `tix` via `TIXOLOGY_TEST_TIX_BIN` or `CARGO_TARGET_DIR`; see [README.md](README.md#ci-migration-source-contract-mci-01)):

~~~sh
uv run --no-project --with pyyaml==6.0.3 python3 -B -m unittest discover -s docs/ci-migration
tix ci migration checks-verify-conversion
cargo test --locked --manifest-path crates/cli/Cargo.toml --test ci_convert_parity
PYTHONPATH=.github/scripts uv run --no-project --with pyyaml==6.0.3 python3 -B -m unittest \
  test_workflows test_phase test_release test_release_inputs test_publish test_ci_images \
  test_post_release_codex_adoption test_apple_release
~~~

Run the dual-host qualification against disposable SQLite and local `workerd`
servers:

~~~sh
uv run --no-project qa/ci_migration_checks_hosts.py
~~~

## Measured local qualification timings

Measured on 2026-12-24 (ARM64 macOS, disposable local hosts, synthetic keys).
These timings **predate this revision** (before keeping all 19 MCI-07 rows in
`missing`, expanding inherited env metadata, and tightening
`tix_shadow_gate.py`):

| Scenario | SQLite (`native`) ms | Local `workerd` ms |
| --- | ---: | ---: |
| Enroll platform listeners (7 pools, 19 bindings) | 1855.3 | 736.8 |
| PR smoke pass and stale supersession | 3681.1 | 470.8 |
| Main 18 checks pass, isolate, and verify | 12720.4 | 2907.9 |
| `fail-fast: false` and lost-listener refusal | 5177.0 | 1203.7 |
