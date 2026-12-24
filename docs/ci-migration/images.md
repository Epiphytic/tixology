# CI image builds and macOS file event qualification (MCI-06)

This document describes the review-only conversion of
`.github/workflows/ci-images.yml` and `.github/workflows/macos-file-events.yml`.
GitHub Actions remains authoritative. Nothing here enables automatic dispatch or
publishes to `ghcr.io/epiphytic/tixology-ci`.

## Conversion command

Use a trusted Python 3.11+ environment with PyYAML 6.0.3 and Tix on `PATH`.
Write the policy and candidate output to a private directory outside the
repository checkout.

```sh
uv run --no-project --with pyyaml==6.0.3 python -B docs/ci-migration/images.py convert \
  --work-dir "$WORK" --shadow-repo 127.0.0.1:5000/shadow/tixology-ci
```

The command invokes `convert.py` with:

```sh
python3 -I -B .agents/skills/actions-to-tix/scripts/convert.py "$ROOT" \
  --workflow .github/workflows/ci-images.yml \
  --workflow .github/workflows/macos-file-events.yml \
  --policy "$WORK/policy.json" --out "$WORK/bundle"
```

It validates `workflow.ttl` with `tix workflow validate -`, repeats the
conversion to confirm idempotence, and checks every output file with
`--verify "$APPROVED"`. On base commit
`de7a1acebe74ff931047151ce6ce36e5452e051e`, the verified candidate digest is
`b2fc18ae0368a12d973368ccb64c3e7135c3906a0e4f6b8bc427c2f333582aab` with
`missing: []` and `active: false`.

## Gaps fed back into `actions-to-tix`

The conversion found five gaps in `.agents/skills/actions-to-tix/`. Each gap is
now fixed in `scripts/convert.py`, `scripts/test_convert.py`, and `SKILL.md`.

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
| Failure policy | `ci-images.yml` sets `fail-fast: false`. | `run_image_matrix()` runs `amd64` and `arm64` independently and supports selective reruns that preserve passing digests. |
| Platforms | `linux/amd64` (`bel-ci`), `linux/arm64` (`laptop-ci`), `darwin/arm64` (`laptop-ci`). | `j0r0` (`image-builder`), `j0r1` (`image-builder`), and `j1r0` (`host`, `volume: "checkout"`). |
| Image pins and offline check | Digest-pinned `FROM` lines, `buildx` `v0.39.1` SHA-256 fallback, stdin-only build, `--network none` verification with `ssh-keygen` Ed25519 sign/verify and `amd64`-only Lean `4.36.0`. | `validate_dockerfile_pins()`, `BUILDX_SHA256`, and `offline_verify_script()` match the workflow byte-for-line in tests. |
| Checkpoints | `ci-images.yml` timeout is 60 minutes; `macos-file-events.yml` timeout is 20 minutes. | Split into `build` (900 s), `verify` (600 s), `publish` (300 s), and `cleanup` (60 s) CLI phases, plus `qualify-macos-file-events` (900 s). |
| Registry isolation | Publishes to `ghcr.io/epiphytic/tixology-ci`. | `assert_shadow_target()` blocks production prefixes, `:latest`, and digest suffixes before Docker runs. Default target is `127.0.0.1:5000/shadow/tixology-ci`. |
| Cleanup | `DOCKER_CONFIG` trap and `if: always()` `docker image rm`. | `run_image_pipeline(phase="all")` removes the local tag and temporary `DOCKER_CONFIG` on pass, failure, digest mismatch, and cancellation. |
| macOS volume check | `qa/macos_file_events.py` on `self-hosted, macOS, ARM64, laptop-ci`. | `qualify_macos()` requires `Darwin` and `arm64`, verifies optional `expected_head`, records `sw_vers` and `HEAD`, supports process-group cancellation, and requires 5/5 trials. |

## Verification results

All unit and host qualification commands ran against base revision
`de7a1acebe74ff931047151ce6ce36e5452e051e`.

| Check | Command | Observed result |
| --- | --- | --- |
| Skill converter suite | `uv run --no-project --with pyyaml==6.0.3 python -B -m unittest discover -s .agents/skills/actions-to-tix/scripts -v` | 9 passed (TDD red showed 3 failures before implementation). |
| MCI-06 unit and parity suite | `uv run --no-project --with pyyaml==6.0.3 python -B -m unittest discover -s docs/ci-migration -p 'test_images.py' -v` | 14 passed, including exact workflow script and buildx pin parity and all four checkpointed CLI phases. |
| SQLite host qualification | `uv run --no-project qa/ci_images_qualification.py` | Passed in `24355.063` ms (concurrent with native macOS run). Bundle digest `b2fc18ae0368a12d973368ccb64c3e7135c3906a0e4f6b8bc427c2f333582aab`, strict platform routing, `amd64` pass, `arm64` fail/rerun/pass, `darwin/arm64` cancel and follow-up pass, and durable supersession verified. |
| Local workerd qualification | `uv run --no-project qa/ci_images_qualification.py` | Passed in `4333.179` ms with the same bundle digest and assertions. |
| Native macOS FSEvents run | `RUSTUP_TOOLCHAIN=1.100.1 python3 -B docs/ci-migration/images.py qualify-macos` | Passed 5/5 trials on macOS `26.6` (`arm64`) in `57.628` s at `de7a1acebe74ff931047151ce6ce36e5452e051e`. |

Note: `qa/ci_images_qualification.py` uses a fake `docker` binary and loopback
shadow registry target `127.0.0.1:5000/shadow/tixology-ci`. Live Linux runner
Docker builds and production GHCR publication remain separate cutover steps.
