# CI image builds and macOS file event qualification (MCI-06)

This document describes the review-only conversion of
`.github/workflows/ci-images.yml` and `.github/workflows/macos-file-events.yml`.
GitHub Actions remains authoritative. Nothing here enables automatic dispatch or
publishes to `ghcr.io/epiphytic/tixology-ci`.

## Conversion command

Use Tix on `PATH`.
Write the policy and candidate output to a private directory outside the
repository checkout.

```sh
tix ci images convert \
  --work-dir "$WORK" --shadow-repo 127.0.0.1:5000/shadow/tixology-ci
```

The underlying converter can also be invoked directly with:

```sh
tix ci convert "$ROOT" \
  --workflow .github/workflows/ci-images.yml \
  --workflow .github/workflows/macos-file-events.yml \
  --policy "$WORK/policy.json" --out "$WORK/bundle"
```

It validates `workflow.ttl` with `tix workflow validate -`, repeats the
conversion to confirm idempotence, and checks every output file with
`--verify "$APPROVED"`. On base commit
`b5e54e0ecf1c114ba42015204610261db04e71d3`, the verified candidate digest is
`2b277d9429ed1de9f76eb92842b25cebd82b0c36ba824df9e2ec1645982cc9f2` with
`missing: []` and `active: false`.

## Gaps fed back into `actions-to-tix`

The conversion found five gaps in `.agents/skills/actions-to-tix/`. Each gap is
now fixed in `crates/ci-ops/src/convert.rs`, `crates/cli/tests/ci_convert_parity.rs`, and `SKILL.md` (replacing retired `scripts/convert.py` and `scripts/test_convert.py`).

1. **Scoped workflow selection**: `--workflow PATH` selects specific files
   under `.github/workflows/` and their transitive local references. It rejects
   duplicate selections, symlinks, paths outside `.github/workflows/`, and files
   without `.yml` or `.yaml` suffixes.
2. **Structural fields and diagnostics**: `FIELDS` now includes `group`,
   `labels`, and `cancel-in-progress`. The converter emits fixed-vocabulary
   review tags without source scalars: `self-hosted-runner`, `native-macos`,
   `always-cleanup`, `serialize-concurrency`, `cancel-in-progress`, and
   `fail-fast-false`.
3. **Native host profiles**: `kind: "host"` renders `host.lock.json` and
   `source.json` for native runners such as `darwin/arm64`. It enforces the
   shell ban, secret path denylist, credential regex, hashed inputs, and check
   timeouts of 900 seconds or less.
4. **Shadow image builder profiles**: `kind: "image-builder"` renders
   `builder.lock.json` and `source.json` for Linux image builds. It requires
   `context: "none"`, `offline_verify: true`, `cleanup_always: true`, a pinned
   recipe in `inputs`, `registry.mode: "shadow"`, loopback or `shadow.invalid/`
   targets without `:latest` or `@`, explicit `forbidden_targets` for
   production registries, a logical `credential_broker`, and check timeouts of
   900 seconds or less.
5. **Admission rules**: an optional `admission` map keyed by workflow file
   index renders `admission.json` and binds it into the candidate digest. It
   records allowed events, `push` branch and path filters, `workflow_dispatch`,
   `ref_guard`, `concurrency`, `fail_fast`, `permissions`, and
   `shadow_isolation`. The converter requires `shadow_isolation: true` when
   `permissions.packages` is `"write"` or any row uses `image-builder`.

## Parity mapping

| Property | Original workflow | Converted representation |
| --- | --- | --- |
| Triggers | `ci-images.yml`: `push` on `main` for `.github/ci/Dockerfile` or `.github/workflows/ci-images.yml`, plus `workflow_dispatch`. `macos-file-events.yml`: `workflow_dispatch`. | `admission.json` and `evaluate_trigger()` enforce exact event, branch, path, and `refs/heads/main` checks. |
| Concurrency | `phase-images-${{ github.ref }}` with `cancel-in-progress: false`. | `ConcurrencyController` keeps the active run, queues one pending run, and replaces only that pending run. |
| Failure policy | `ci-images.yml` sets `fail-fast: false`. | `run_image_matrix()` runs `amd64` and `arm64` independently (catching per-arch exceptions with redacted error details), records `recipe_sha256` in each row, and rejects stale rows from a different Dockerfile on selective reruns. |
| Platforms | `linux/amd64` (`bel-ci`), `linux/arm64` (`laptop-ci`), `darwin/arm64` (`laptop-ci`). | `j0r0` (`image-builder`), `j0r1` (`image-builder`), and `j1r0` (`host`, `volume: "checkout"`, declaring `python3` `3.11.0`, `rustc` `1.100.1`, and `cargo` `1.100.1`, invoking `tix ci images qualify-macos` with `qa/macos_file_events.py` and `.github/scripts/runner-rust.sh` hashed as inputs). |
| Image pins and offline check | Digest-pinned `FROM` lines, `buildx` `v0.39.1` SHA-256 fallback (`curl --retry 5`), stdin-only build, `--network none` verification with `ssh-keygen` Ed25519 sign/verify and `amd64`-only Lean `4.36.0`. | `validate_dockerfile_pins()`, `BUILDX_SHA256`, `download_buildx_ureq()` / `download_buildx_curl()` (5 retries, HTTPS-only redirects, per-read timeout, cancellation checks), and `offline_verify_script()` match the workflow in tests. Subprocess output drains concurrently to avoid pipe deadlocks. |
| Checkpoints | `ci-images.yml` timeout is 60 minutes; `macos-file-events.yml` timeout is 20 minutes. | Split into `build` (900 s), `verify` (600 s), `publish` (300 s), and `cleanup` (60 s) CLI phases, plus `qualify-macos-file-events` (900 s) invoking `tix ci images qualify-macos`. |
| Registry isolation | Publishes to `ghcr.io/epiphytic/tixology-ci`. | `assert_shadow_target()` blocks production prefixes, `:latest`, and digest suffixes before Docker runs. Default target is `127.0.0.1:5000/shadow/tixology-ci`. |
| Cleanup | `DOCKER_CONFIG` trap and `if: always()` `docker image rm`. | `run_image_pipeline(phase="all")` installs `SIGTERM`/`SIGINT`/`SIGHUP` handlers in `main()`, terminates child process groups with `SIGTERM` (3 s grace) before `SIGKILL`, removes the local tag and temporary `DOCKER_CONFIG` on pass, failure, digest mismatch, and cancellation, and propagates `docker image rm` failures into the `--phase all` outcome. |
| macOS volume check | `qa/macos_file_events.py` on `self-hosted, macOS, ARM64, laptop-ci` after sourcing `.github/scripts/runner-rust.sh`. | Emitted `j1r0` argv invokes `tix ci images qualify-macos` (with optional `--expected-head`). `qualify_macos()` requires `Darwin` and `arm64`, verifies optional `expected_head`, records `sw_vers` and `HEAD`, sources `.github/scripts/runner-rust.sh` in a temporary `RUNNER_TEMP` and verifies `rustc 1.100.1` before running the probe (unless `--skip-rust-setup` is passed), terminates process groups with `SIGTERM` (3 s grace) before `SIGKILL`, and requires 5/5 trials. |

## Verification results

> Note: Entries below referring to retired Python scripts (`convert.py`, `test_convert.py`, `images.py`, `test_images.py`) are **historical** results recorded against `b5e54e0ecf1c114ba42015204610261db04e71d3` / `de7a1acebe74ff931047151ce6ce36e5452e051e` prior to retirement in `pcr-05`. Use `tix ci images ...` and `cargo test --locked --manifest-path crates/ci-ops/Cargo.toml --test pcr05_images` for current runs.

Unit and conversion suites below are historical records from rebased revision
`b5e54e0ecf1c114ba42015204610261db04e71d3` with the review fixes applied.

| Check | Command | Observed result |
| --- | --- | --- |
| Skill converter suite (historical) | `cargo test --locked --manifest-path crates/cli/Cargo.toml --test ci_convert_parity` (replaced retired `test_convert.py`) | Historical Python run: 9 passed. |
| MCI-06 unit and parity suite (historical) | `cargo test --locked --manifest-path crates/ci-ops/Cargo.toml --test pcr05_images` (replaced retired `test_images.py`) | Historical Python run: 22 passed, including 256 KB stderr draining, CLI `SIGTERM` cancellation and cleanup, `SIGTERM`-before-`SIGKILL` grandchild termination on cancel and timeout, emitted `qualify-macos` argv with `--expected-head` and Rust provisioning, `run_image_matrix` `OSError` isolation and stale `recipe_sha256` rejection, buildx download retries/timeout, and `--phase all` cleanup failure propagation. |
| Existing CI image tests | `uv run --with pyyaml==6.0.3 python3 -B -m unittest discover -s .github/scripts -p 'test_ci_images.py' -v` | 4 passed. |
| SQLite host qualification (prior revision) | `uv run --no-project qa/ci_images_qualification.py` | Recorded at `de7a1acebe74ff931047151ce6ce36e5452e051e` (bundle digest `b2fc18ae0368a12d973368ccb64c3e7135c3906a0e4f6b8bc427c2f333582aab`) in `24355.063` ms; not rerun in this review-fix pass. |
| Local workerd qualification (prior revision) | `uv run --no-project qa/ci_images_qualification.py` | Recorded at `de7a1acebe74ff931047151ce6ce36e5452e051e` (bundle digest `b2fc18ae0368a12d973368ccb64c3e7135c3906a0e4f6b8bc427c2f333582aab`) in `4333.179` ms; not rerun in this review-fix pass. |
| Native macOS FSEvents run (historical) | `RUSTUP_TOOLCHAIN=1.100.1 tix ci images qualify-macos` (replaced retired `images.py qualify-macos`) | Historical run recorded at `de7a1acebe74ff931047151ce6ce36e5452e051e` on macOS `26.6` (`arm64`), 5/5 trials passed in `57.628` s; not rerun in this review-fix pass. |

Note: `qa/ci_images_qualification.py` uses a fake `docker` binary and loopback
shadow registry target `127.0.0.1:5000/shadow/tixology-ci`. Its
`build-verify-publish-amd64` and `build-verify-publish-arm64` check IDs carry
only the `--phase build` argv from `builder.lock.json` (`crates/ci-ops/tests/pcr05_images.rs`
exercises library `phase: "build"` and `"all"`; standalone `verify`, `publish`,
and `cleanup` CLI invocations are not tested separately in Rust), and its macOS
receipt uses a simulated `"5/5 native watcher trials passed."` log line rather
than executing the native FSEvents probe inside the dispatch qualification
script. Live Linux runner Docker builds and production GHCR publication remain
separate cutover steps.
