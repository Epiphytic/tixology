# Python-to-Rust migration inventory

This document maps every remaining tracked non-QA Python file in this repository at commit `641a2bb01249ed08c7d2b79ce225f72f00a9109d` after the RCP-11 retirement pass.
The machine-readable source of truth is [python-migration-inventory.json](python-migration-inventory.json).
The ratified target design is in [rust-cli-platform-v2.md](rust-cli-platform-v2.md).

## Summary

- Original RCP-01 baseline (`0890262254ee75326bd3cd847255fb1b216b4a2e`): **210** files (63,604 lines).
- Retired in RCP-11: **80** files (28,739 lines, 45.2% reduction).
- Remaining tracked non-QA Python files: **130** (34,865 lines).
- Test files under `qa/` stay outside this inventory.

### Counts by classification (remaining)

| Classification | Files | Meaning |
| --- | ---: | --- |
| `modular-rust-crate` | 87 | Preserved for live CI workflows, `deploy.sh`/`setup.sh`, embedded Codex release selector, active hook protocol, or differential parity checks. |
| `wasm-shared-crate` | 6 | Pure validation, policy, model, or ontology logic compiled for native CLI and `crates/dashboard-web` (`wasm32-unknown-unknown`); Python copies remain only for active CI/parity tests. |
| `external-schema-config` | 0 | Pure high-touch mapping, policy catalog, roster, or registry data moved into a versioned JSON or TOML schema file. |
| `test-only-harness` | 37 | Test suite, fixture, vector generator, or offline qualification script. Do not invoke it in production runtime. |

### Counts by directory group (remaining)

| Directory group | Files | Lines |
| --- | ---: | ---: |
| `.devcontainer/tix-ci` | 10 | 2,366 |
| `.devcontainer/tix-worker` | 2 | 319 |
| `.github/scripts` | 18 | 4,058 |
| `crates/agent-session` | 1 | 109 |
| `crates/agent-transport` | 2 | 231 |
| `crates/identity` | 8 | 1,368 |
| `crates/native` | 2 | 142 |
| `crates/worker` | 3 | 1,413 |
| `deploy` | 1 | 252 |
| `deploy/cloudflare` | 12 | 4,109 |
| `deploy/hourly-build-check` | 3 | 1,118 |
| `deploy/native-pool` | 2 | 668 |
| `docs/checks` | 2 | 285 |
| `docs/ci-migration` | 2 | 301 |
| `integrations/agent-turn` | 47 | 14,784 |
| `integrations/beads-sync` | 1 | 224 |
| `integrations/native-pool` | 13 | 2,957 |
| `integrations/queue-watcher` | 1 | 161 |

## Remaining tracked files

### `.devcontainer/tix-ci` (10 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `.devcontainer/tix-ci/driver.py` | 491 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: exercised by phase-checks.yml CI runner unit suite (.devcontainer/tix-ci/test_*.py). Original note: Serial CI listener slot orchestrator; migrate to crates/ci-ops listener engine. |
| `.devcontainer/tix-ci/prebuild.py` | 138 | `modular-rust-crate` | crates/plugin-sandbox-devcontainer | RCP-07 | Preserved in RCP-11: exercised by phase-checks.yml CI runner unit suite (.devcontainer/tix-ci/test_*.py). Original note: Local Podman qualification for immutable Tix CLI build images; migrate to devcontainer sandbox plugin crate. |
| `.devcontainer/tix-ci/release/statement.py` | 198 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: exercised by phase-checks.yml CI runner unit suite (.devcontainer/tix-ci/test_*.py). Original note: Offline release approval envelope reconstructor; migrate to crates/ci-ops release checks. |
| `.devcontainer/tix-ci/release/test_statement.py` | 264 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 | Test-only unit harness for tix-ci scripts; never invoked in production runtime. |
| `.devcontainer/tix-ci/review.py` | 173 | `modular-rust-crate` | crates/ci-ops (unified reviewer listener) | RCP-08, RCP-13 | Preserved in RCP-11: exercised by phase-checks.yml CI runner unit suite (.devcontainer/tix-ci/test_*.py). Original note: Public review protocol acceptor; converges into the unified configurable reviewer listener with deterministic signed results. |
| `.devcontainer/tix-ci/runner.py` | 228 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: exercised by phase-checks.yml CI runner unit suite (.devcontainer/tix-ci/test_*.py). Original note: Signed reservation host executor; migrate to crates/ci-ops runner. |
| `.devcontainer/tix-ci/shadow.py` | 108 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: exercised by phase-checks.yml CI runner unit suite (.devcontainer/tix-ci/test_*.py). Original note: Shadow CI benchmark sample collector; migrate to crates/ci-ops shadow telemetry. |
| `.devcontainer/tix-ci/test_driver.py` | 481 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 | Test-only unit harness for tix-ci scripts; never invoked in production runtime. |
| `.devcontainer/tix-ci/test_prebuild.py` | 62 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 | Test-only unit harness for tix-ci scripts; never invoked in production runtime. |
| `.devcontainer/tix-ci/test_runner.py` | 223 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 | Test-only unit harness for tix-ci scripts; never invoked in production runtime. |

### `.devcontainer/tix-worker` (2 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `.devcontainer/tix-worker/launch.py` | 258 | `modular-rust-crate` | crates/plugin-sandbox-devcontainer | RCP-07 | Preserved in RCP-11: invoked by Makefile target devcontainer-worker and tested by test_launch.py. Original note: Podman claim launcher outside source checkout; migrate to devcontainer sandbox plugin crate. |
| `.devcontainer/tix-worker/test_launch.py` | 61 | `test-only-harness` | crates/plugin-sandbox-devcontainer tests (retire after Rust parity in RCP-11) | RCP-11 | Test-only unit/dispatch harness for tix-worker scripts; never invoked in production runtime. |

### `.github/scripts` (18 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `.github/scripts/apple_release.py` | 197 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: active GitHub Actions workflow, release.py --verify-dep-info, or .github/scripts 93-test suite dependency. Original note: Official Tix release puller for Apple Silicon signing gate; migrate to crates/ci-ops. |
| `.github/scripts/bundle_codex_release.py` | 61 | `modular-rust-crate` | crates/plugin-harness + crates/ci-ops | RCP-06, RCP-08 | Preserved in RCP-11: active GitHub Actions workflow, release.py --verify-dep-info, or .github/scripts 93-test suite dependency. Original note: Deterministic agent-turn release asset bundler; migrate to crates/plugin-harness and crates/ci-ops. |
| `.github/scripts/check-apt-mirror.py` | 219 | `test-only-harness` | qa/ installer qualification harness (test-only) | RCP-11 | Test-only offline qualification script exercising signed local APT metadata and HTTP proxy; never invoked in production runtime. |
| `.github/scripts/phase.py` | 72 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: active GitHub Actions workflow, release.py --verify-dep-info, or .github/scripts 93-test suite dependency. Original note: Phase completion release validator; migrate to crates/ci-ops. |
| `.github/scripts/post_release_codex_adoption.py` | 435 | `modular-rust-crate` | crates/plugin-harness + crates/ci-ops | RCP-06, RCP-08 | Preserved in RCP-11: active GitHub Actions workflow, release.py --verify-dep-info, or .github/scripts 93-test suite dependency. Original note: Enrolled Codex home stable release installer and verifier; migrate to crates/plugin-harness and crates/ci-ops. |
| `.github/scripts/pr_smoke.py` | 181 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: active GitHub Actions workflow, release.py --verify-dep-info, or .github/scripts 93-test suite dependency. Original note: Targeted PR check selector from Git paths; migrate to crates/ci-ops. |
| `.github/scripts/release.py` | 130 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: active GitHub Actions workflow, release.py --verify-dep-info, or .github/scripts 93-test suite dependency. Original note: Release version, provenance, and compiler input verifier; migrate to crates/ci-ops. |
| `.github/scripts/stage_codex_release.py` | 300 | `modular-rust-crate` | crates/plugin-harness + crates/ci-ops | RCP-06, RCP-08 | Preserved in RCP-11: active GitHub Actions workflow, release.py --verify-dep-info, or .github/scripts 93-test suite dependency. Original note: Attested agent-turn bundle publisher; migrate to crates/plugin-harness and crates/ci-ops. |
| `.github/scripts/test_apple_release.py` | 159 | `test-only-harness` | crates/ci-ops tests (retire migrated script tests in RCP-11) | RCP-11 | Test-only CI script unit suite; never invoked in production runtime. |
| `.github/scripts/test_ci_images.py` | 117 | `test-only-harness` | crates/ci-ops tests (retire migrated script tests in RCP-11) | RCP-11 | Test-only CI script unit suite; never invoked in production runtime. |
| `.github/scripts/test_phase.py` | 225 | `test-only-harness` | crates/ci-ops tests (retire migrated script tests in RCP-11) | RCP-11 | Test-only CI script unit suite; never invoked in production runtime. |
| `.github/scripts/test_post_release_codex_adoption.py` | 311 | `test-only-harness` | crates/ci-ops tests (retire migrated script tests in RCP-11) | RCP-11 | Test-only CI script unit suite; never invoked in production runtime. |
| `.github/scripts/test_publish.py` | 293 | `test-only-harness` | crates/ci-ops tests (retire migrated script tests in RCP-11) | RCP-11 | Test-only CI script unit suite; never invoked in production runtime. |
| `.github/scripts/test_release.py` | 46 | `test-only-harness` | crates/ci-ops tests (retire migrated script tests in RCP-11) | RCP-11 | Test-only CI script unit suite; never invoked in production runtime. |
| `.github/scripts/test_release_inputs.py` | 70 | `test-only-harness` | crates/ci-ops tests (retire migrated script tests in RCP-11) | RCP-11 | Test-only CI script unit suite; never invoked in production runtime. |
| `.github/scripts/test_workflows.py` | 729 | `test-only-harness` | crates/ci-ops tests (retire migrated script tests in RCP-11) | RCP-11 | Test-only CI script unit suite; never invoked in production runtime. |
| `.github/scripts/tix_event.py` | 311 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: active GitHub Actions workflow, release.py --verify-dep-info, or .github/scripts 93-test suite dependency. Original note: Authenticated GitHub PR event bridge; migrate to crates/ci-ops github-events bridge plugin. |
| `.github/scripts/tix_shadow.py` | 202 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: active GitHub Actions workflow, release.py --verify-dep-info, or .github/scripts 93-test suite dependency. Original note: Authenticated command attempt shadow reporter; migrate to crates/ci-ops. |

### `crates/agent-session` (1 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `crates/agent-session/tests/fixtures/native.py` | 109 | `test-only-harness` | crates/agent-session/tests/fixtures/ (retain test-only fixture) | RCP-11 | Test-only synthetic stdio CLI fixture for agent-session integration tests; never invoked in production runtime. |

### `crates/agent-transport` (2 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `crates/agent-transport/tests/fixtures/chatgpt.py` | 69 | `test-only-harness` | crates/agent-transport/tests/fixtures/ (retain test-only fixture) | RCP-11 | Test-only synthetic ChatGPT CLI fixture for agent-transport tests; never invoked in production runtime. |
| `crates/agent-transport/tests/fixtures/native.py` | 162 | `test-only-harness` | crates/agent-transport/tests/fixtures/ (retain test-only fixture) | RCP-11 | Test-only synthetic stdio CLI fixture with no network or model access; never invoked in production runtime. |

### `crates/identity` (8 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `crates/identity/tools/consume_providers.py` | 301 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: exercised by Makefile unit-tests (test_consume_providers.py / test_verify_upstream.py). Original note: Consumes pinned provider evidence and reports gate eligibility; migrate to crates/ci-ops. |
| `crates/identity/tools/decision_vectors.py` | 87 | `test-only-harness` | crates/identity/tools/ or crates/ci-ops tests (test-only) | RCP-11 | Test-only generator for disposable DSSE decision vectors; never invoked in production runtime. |
| `crates/identity/tools/provider_model.py` | 75 | `wasm-shared-crate` | crates/plugin-sdk | RCP-03, RCP-08, RCP-09 | Preserved in RCP-11: exercised by Makefile unit-tests (test_consume_providers.py / test_verify_upstream.py). Original note: Pure bounded JSON and outcome model for provider evidence shared across CLI, CI ops, and dashboard-web via WASM. |
| `crates/identity/tools/provider_reports.py` | 178 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: exercised by Makefile unit-tests (test_consume_providers.py / test_verify_upstream.py). Original note: Reads independently signed review and attested analysis reports; migrate to crates/ci-ops. |
| `crates/identity/tools/provider_review_vectors.py` | 60 | `test-only-harness` | crates/identity/tools/ or crates/ci-ops tests (test-only) | RCP-11 | Test-only generator for disposable provider review evidence; never invoked in production runtime. |
| `crates/identity/tools/test_consume_providers.py` | 414 | `test-only-harness` | crates/identity/tools/ or crates/ci-ops tests (test-only) | RCP-11 | Test-only offline unit suite for provider scope, provenance, and cache; never invoked in production runtime. |
| `crates/identity/tools/test_verify_upstream.py` | 88 | `test-only-harness` | crates/identity/tools/ or crates/ci-ops tests (test-only) | RCP-11 | Test-only offline unit suite for GitHub CLI attestation adapter; never invoked in production runtime. |
| `crates/identity/tools/verify_upstream.py` | 165 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: exercised by Makefile unit-tests (test_consume_providers.py / test_verify_upstream.py). Original note: Verifies local GitHub attestations and evidence bindings; migrate to crates/ci-ops. |

### `crates/native` (2 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `crates/native/scripts/baseline.py` | 115 | `test-only-harness` | crates/native/scripts/ (benchmark harness, test-only) | RCP-11 | Test-only local release binary benchmark harness with isolated SQLite DB; never invoked in production runtime. |
| `crates/native/scripts/signing.py` | 27 | `test-only-harness` | crates/native/scripts/ (fixture signing helper, test-only) | RCP-11 | Test-only disposable fixture key signing helper for local requests; never invoked in production runtime. |

### `crates/worker` (3 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `crates/worker/tests/fixture_overlap.py` | 100 | `test-only-harness` | crates/worker/tests/ (retain test-only workerd harness) | RCP-11 | Test-only Wrangler fixture overlap and crash restart checker; never invoked in production runtime. |
| `crates/worker/tests/local.py` | 1247 | `test-only-harness` | crates/worker/tests/ (retain test-only workerd harness) | RCP-11 | Test-only local workerd HTTP conformance runner; never invoked in production runtime. |
| `crates/worker/tests/test_fixture_overlap.py` | 66 | `test-only-harness` | crates/worker/tests/ (retain test-only workerd harness) | RCP-11 | Test-only offline unit check for shared Wrangler cache; never invoked in production runtime. |

### `deploy` (1 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `deploy/workflow-reconcile.py` | 252 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: differential parity reference for qa/test_rcp08_parity.py and qa/test_workflow_reconciliation.py. Original note: Compares frozen recovery inventory with signed workflow readback; migrate to crates/pool-ops. |

### `deploy/cloudflare` (12 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `deploy/cloudflare/bundle_dashboard.py` | 37 | `modular-rust-crate` | crates/plugin-cloud-cloudflare | RCP-07 | Preserved in RCP-11: called by deploy/cloudflare/deploy.sh and drift-guarded by crates/plugin-cloud-cloudflare/tests/conformance.rs. Original note: Packages reviewed browser files and WASM modules into Worker bundle; migrate to crates/plugin-cloud-cloudflare. |
| `deploy/cloudflare/ontology_batch.py` | 159 | `modular-rust-crate` | crates/ontology-ops | RCP-08 | Preserved in RCP-11: active Dev ontology publication/sync workflow, phase-checks.yml test dependency, or qa/test_rcp08_parity.py reference. Original note: Coalesces Dev graph publication on coordinator; migrate to crates/ontology-ops. |
| `deploy/cloudflare/publish_ontology.py` | 583 | `modular-rust-crate` | crates/ontology-ops | RCP-08 | Preserved in RCP-11: active Dev ontology publication/sync workflow, phase-checks.yml test dependency, or qa/test_rcp08_parity.py reference. Original note: Publishes reviewed repository graphs and verifies SHA-256 commitments; migrate to crates/ontology-ops. |
| `deploy/cloudflare/repository_ontology_sync.py` | 877 | `wasm-shared-crate` | crates/ontology + crates/ontology-ops | RCP-08, RCP-09 | Preserved in RCP-11: active Dev ontology publication/sync workflow, phase-checks.yml test dependency, or qa/test_rcp08_parity.py reference. Original note: Split pure Turtle module hashing and deterministic patch planning into WASM-shared crates/ontology; move descriptor-based worktree reads and Git subprocess.Popen execution into Layer 2 crates/ontology-ops. |
| `deploy/cloudflare/repository_ontology_transport.py` | 252 | `modular-rust-crate` | crates/ontology-ops | RCP-08 | Preserved in RCP-11: active Dev ontology publication/sync workflow, phase-checks.yml test dependency, or qa/test_rcp08_parity.py reference. Original note: Reads and verifies revision-bound RDF parts via signed client; migrate to crates/ontology-ops. |
| `deploy/cloudflare/sync_repository_ontology.py` | 278 | `modular-rust-crate` | crates/ontology-ops | RCP-08 | Preserved in RCP-11: active Dev ontology publication/sync workflow, phase-checks.yml test dependency, or qa/test_rcp08_parity.py reference. Original note: Synchronizes committed repository ontology sources; migrate to crates/ontology-ops. |
| `deploy/cloudflare/tests/test_deploy.py` | 373 | `test-only-harness` | crates/plugin-cloud-cloudflare & crates/ontology-ops tests (retire in RCP-11) | RCP-11 | Test-only unit suite for Cloudflare deployment and ontology sync scripts; never invoked in production runtime. |
| `deploy/cloudflare/tests/test_ontology_batch.py` | 101 | `test-only-harness` | crates/plugin-cloud-cloudflare & crates/ontology-ops tests (retire in RCP-11) | RCP-11 | Test-only unit suite for Cloudflare deployment and ontology sync scripts; never invoked in production runtime. |
| `deploy/cloudflare/tests/test_publish_ontology.py` | 768 | `test-only-harness` | crates/plugin-cloud-cloudflare & crates/ontology-ops tests (retire in RCP-11) | RCP-11 | Test-only unit suite for Cloudflare deployment and ontology sync scripts; never invoked in production runtime. |
| `deploy/cloudflare/tests/test_repository_ontology_sync.py` | 375 | `test-only-harness` | crates/plugin-cloud-cloudflare & crates/ontology-ops tests (retire in RCP-11) | RCP-11 | Test-only unit suite for Cloudflare deployment and ontology sync scripts; never invoked in production runtime. |
| `deploy/cloudflare/tests/test_repository_ontology_transport.py` | 137 | `test-only-harness` | crates/plugin-cloud-cloudflare & crates/ontology-ops tests (retire in RCP-11) | RCP-11 | Test-only unit suite for Cloudflare deployment and ontology sync scripts; never invoked in production runtime. |
| `deploy/cloudflare/tests/test_sync_repository_ontology.py` | 169 | `test-only-harness` | crates/plugin-cloud-cloudflare & crates/ontology-ops tests (retire in RCP-11) | RCP-11 | Test-only unit suite for Cloudflare deployment and ontology sync scripts; never invoked in production runtime. |

### `deploy/hourly-build-check` (3 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `deploy/hourly-build-check/blocker_review.py` | 450 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: exercised by qa/test_blocker_review.py in Makefile unit-tests. Original note: Hourly build pool supervision, queue observation, and retrospective wake/reporting automation; migrate to crates/pool-ops. |
| `deploy/hourly-build-check/observe.py` | 309 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: invoked by deploy/hourly-build-check/check.sh. Original note: Hourly build pool supervision, queue observation, and retrospective wake/reporting automation; migrate to crates/pool-ops. |
| `deploy/hourly-build-check/supervision.py` | 359 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: differential parity reference for qa/test_rcp08_parity.py. Original note: Hourly build pool supervision, queue observation, and retrospective wake/reporting automation; migrate to crates/pool-ops. |

### `deploy/native-pool` (2 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `deploy/native-pool/install-plugin-cutover.py` | 418 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: exercised by qa/test_assignment_upgrade.py in release-checks.yml and workflow-handoffs.yml. Original note: Native pool installer, preflight, and enrollment automation; migrate to crates/pool-ops with roster/timeout/alias parameters in .tixology/config.toml (RCP-02). |
| `deploy/native-pool/install-reviewer-registration.py` | 250 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: exercised by qa/test_native_pool_observer_stop_gate.py and restartability tests. Original note: Native pool installer, preflight, and enrollment automation; migrate to crates/pool-ops with roster/timeout/alias parameters in .tixology/config.toml (RCP-02). |

### `docs/checks` (2 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `docs/checks/test_contract.py` | 134 | `test-only-harness` | docs/checks/ (retain test-only vector suite) | RCP-11 | Test-only offline interoperability vector checker; never invoked in production runtime. |
| `docs/checks/vectors.py` | 151 | `test-only-harness` | docs/checks/ (retain test-only vector generator) | RCP-11 | Test-only offline vector generator using public fixture keys; never invoked in production runtime. |

### `docs/ci-migration` (2 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `docs/ci-migration/claims.py` | 117 | `test-only-harness` | docs/ci-migration/ (retire after MCI-12 in RCP-11) | RCP-11 | Test-only shadow-trial claim snapshot helper; retired after MCI-12 in RCP-11 and not production runtime. |
| `docs/ci-migration/observations.py` | 184 | `test-only-harness` | docs/ci-migration/ (retire after MCI-12 in RCP-11) | RCP-11 | Test-only unsigned listener sample reconciler for shadow trials; not production runtime. |

### `integrations/agent-turn` (47 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `integrations/agent-turn/scripts/activity.py` | 703 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/agent-launch.py` | 538 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/assignment.py` | 335 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/attempt_telemetry.py` | 305 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/attended-recovery.py` | 329 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/build-observer.py` | 590 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/code_index_cache.py` | 367 | `modular-rust-crate` | crates/code-search + crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Local code cache integrity and post-edit dirty-path tracking; consolidate into crates/code-search (PR #788) and crates/turn-runtime. |
| `integrations/agent-turn/scripts/code_index_dirty.py` | 107 | `modular-rust-crate` | crates/code-search + crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Local code cache integrity and post-edit dirty-path tracking; consolidate into crates/code-search (PR #788) and crates/turn-runtime. |
| `integrations/agent-turn/scripts/codex_hook_marketplace.py` | 138 | `modular-rust-crate` | crates/plugin-harness | RCP-06 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Harness-specific enrollment, preflight, release launch, or Stop adapter; unify behind HarnessPlugin trait. |
| `integrations/agent-turn/scripts/codex_inventory_lock.py` | 38 | `modular-rust-crate` | crates/plugin-harness | RCP-06 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Harness-specific enrollment, preflight, release launch, or Stop adapter; unify behind HarnessPlugin trait. |
| `integrations/agent-turn/scripts/codex_preflight.py` | 447 | `modular-rust-crate` | crates/plugin-harness | RCP-06 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Harness-specific enrollment, preflight, release launch, or Stop adapter; unify behind HarnessPlugin trait. |
| `integrations/agent-turn/scripts/codex_release_launch.py` | 408 | `modular-rust-crate` | crates/plugin-harness | RCP-06 | Preserved in RCP-11: embedded via include_str! in crates/cli/src/codex_release.rs and verified by release/CI suites. Original note: Harness-specific enrollment, preflight, release launch, or Stop adapter; unify behind HarnessPlugin trait. |
| `integrations/agent-turn/scripts/codex_release_registry.py` | 823 | `modular-rust-crate` | crates/plugin-harness + schemas/plugins/codex-releases.v1.json | RCP-06 | Preserved in RCP-11: embedded via include_str! in crates/cli/src/codex_release.rs and verified by release/CI suites. Original note: Implements mutable, locked release registry lifecycle (reserve, bind, reject, retire, collect); migrate executable state machine to crates/plugin-harness and externalize immutable release digest data to schemas/plugins/codex-releases.v1.json. |
| `integrations/agent-turn/scripts/command_activity.py` | 228 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/commit-notification-hook.py` | 98 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/commit_notifications.py` | 427 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/detached_handoff.py` | 399 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/execution_brief.py` | 84 | `wasm-shared-crate` | crates/turn-policy | RCP-05, RCP-09 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Pure execution-brief-v1 canonical envelope verifier and renderer shared with dashboard-web via WASM. |
| `integrations/agent-turn/scripts/file_activity.py` | 623 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/git_activity_capture.py` | 535 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/intake-hook.py` | 90 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/intake.py` | 498 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/lease_heartbeat.py` | 206 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/live_release.py` | 62 | `modular-rust-crate` | crates/plugin-harness + crates/turn-runtime + schemas/plugin-manifest/v1/schema.json | RCP-03, RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Verifies a release, acquires a lock, and invokes os.execv; migrate verification/lock/exec behavior to crates/plugin-harness and crates/turn-runtime while externalizing dispatch metadata in schemas/plugin-manifest/v1/schema.json. |
| `integrations/agent-turn/scripts/managed_secrets.py` | 245 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/memory_delivery.py` | 128 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/memory_hook.py` | 180 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/notification_delivery.py` | 378 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/opencode_adapter.py` | 340 | `modular-rust-crate` | crates/plugin-harness | RCP-06 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Harness-specific enrollment, preflight, release launch, or Stop adapter; unify behind HarnessPlugin trait. |
| `integrations/agent-turn/scripts/path_policy.py` | 608 | `wasm-shared-crate` | crates/turn-policy + crates/turn-runtime | RCP-05, RCP-09 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Split pure signed path-policy-v1 evaluation into WASM-shared crates/turn-policy; move locked fsynced on-disk Ledger, signed policy lookup subprocess, and Git subprocess handling into Layer 2 crates/turn-runtime. |
| `integrations/agent-turn/scripts/path_policy_hook.py` | 228 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/pool_rollout.py` | 535 | `modular-rust-crate` | crates/pool-ops | RCP-05, RCP-08 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Local pool rollout and standby role worker orchestration; migrate to crates/pool-ops. |
| `integrations/agent-turn/scripts/process_identity.py` | 30 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/read-ontology.py` | 85 | `modular-rust-crate` | crates/ontology-ops | RCP-05, RCP-08 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Repository ontology merge preview and intake-advertised source reader; migrate to crates/ontology-ops. |
| `integrations/agent-turn/scripts/repository_ontology.py` | 174 | `wasm-shared-crate` | crates/ontology + crates/ontology-ops | RCP-05, RCP-08, RCP-09 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Split pure Turtle root and OWL import closure parsing into WASM-shared crates/ontology; move worktree file reads and Git environment handling into Layer 2 crates/ontology-ops. |
| `integrations/agent-turn/scripts/review-apply.py` | 363 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/role_guidance.py` | 98 | `wasm-shared-crate` | crates/turn-policy | RCP-05, RCP-09 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Pure read-only role command guidance projection shared between CLI and dashboard-web via WASM. |
| `integrations/agent-turn/scripts/role_standby.py` | 738 | `modular-rust-crate` | crates/pool-ops | RCP-05, RCP-08 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Local pool rollout and standby role worker orchestration; migrate to crates/pool-ops. |
| `integrations/agent-turn/scripts/stop_supervisor.py` | 265 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/tix_command.py` | 125 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/trace-hook.py` | 93 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/trace_context.py` | 131 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/turn-update.py` | 842 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/turn_binding.py` | 52 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/scripts/worker_loop.py` | 538 | `modular-rust-crate` | crates/turn-runtime | RCP-05 | Preserved in RCP-11: active agent-turn@tixology hook protocol, workflow-lean verification, or QA lifecycle/parity test dependency. Original note: Hot-path agent-turn hook, binding, activity, lease, or recovery runtime script; migrate to crates/turn-runtime with externalized harness event/tool mappings. |
| `integrations/agent-turn/skills/ci-setup/ci_lock.py` | 149 | `modular-rust-crate` | crates/ci-ops | RCP-08 | Preserved in RCP-11: exercised by phase-checks.yml ci-setup unit suite. Original note: Offline CI profile lock preparer and verifier; migrate to crates/ci-ops. |
| `integrations/agent-turn/skills/ci-setup/test_lock.py` | 81 | `test-only-harness` | crates/ci-ops tests (retire in RCP-11) | RCP-11 | Test-only unit suite for ci_lock profile verification; never invoked in production runtime. |

### `integrations/beads-sync` (1 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `integrations/beads-sync/sync.py` | 224 | `modular-rust-crate` | crates/ci-ops (beads-sync bridge plugin) | RCP-08 | Preserved in RCP-11: differential parity and benchmark reference for qa/test_rcp08_parity.py and qa/benchmark_rcp08_ops.py. Original note: Beads tracker reconciliation bridge; migrate to BridgePlugin implementation in crates/ci-ops. |

### `integrations/native-pool` (13 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `integrations/native-pool/builder_roster.py` | 53 | `modular-rust-crate` | crates/pool-ops + .tixology/config.toml + schemas/central-config/v1/schema.json | RCP-02, RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Implements slot admission, launch locking, and bootstrap gating; migrate executable enforcement to crates/pool-ops and move declarative roster data to .tixology/config.toml validated by schemas/central-config/v1/schema.json. |
| `integrations/native-pool/detached_reassignment.py` | 543 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. |
| `integrations/native-pool/detached_reviewer.py` | 349 | `modular-rust-crate` | crates/pool-ops | RCP-08, RCP-13 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. Also converges into the unified configurable reviewer listener (RCP-13). |
| `integrations/native-pool/expired_reassignment.py` | 208 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. |
| `integrations/native-pool/held_alias_policy.py` | 254 | `modular-rust-crate` | crates/pool-ops + .tixology/config.toml + schemas/central-config/v1/schema.json | RCP-02, RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Performs digest and ownership checks, Git checkout checks, locking, and atomic publish; migrate runtime enforcement to crates/pool-ops and move alias policy data to .tixology/config.toml validated by schemas/central-config/v1/schema.json. |
| `integrations/native-pool/migration_inventory.py` | 139 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. |
| `integrations/native-pool/migration_stage.py` | 62 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. |
| `integrations/native-pool/plugin_cutover.py` | 175 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. |
| `integrations/native-pool/provider_capacity.py` | 404 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. |
| `integrations/native-pool/recover-held.py` | 132 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. |
| `integrations/native-pool/reviewer_registration.py` | 111 | `modular-rust-crate` | crates/pool-ops | RCP-08, RCP-13 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. Also converges into the unified configurable reviewer listener (RCP-13). |
| `integrations/native-pool/scheduler_guard.py` | 101 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. |
| `integrations/native-pool/slot_capacity.py` | 426 | `modular-rust-crate` | crates/pool-ops | RCP-08 | Preserved in RCP-11: active Makefile/QA dependency (scheduler_guard, test_rcp08_parity, comparative benchmark, or installer test). Original note: Native pool supervision, custody, capacity, or retrospective runtime automation; migrate to crates/pool-ops. |

### `integrations/queue-watcher` (1 files)

| Path | Lines | Classification | Target | Owner | Rationale |
| --- | ---: | --- | --- | --- | --- |
| `integrations/queue-watcher/watcher.py` | 161 | `modular-rust-crate` | crates/ci-ops (queue-watcher bridge plugin) | RCP-08 | Preserved in RCP-11: differential parity and benchmark reference for qa/test_rcp08_parity.py and qa/benchmark_rcp08_ops.py. Original note: Periodic read-only Tix queue observer; migrate to BridgePlugin implementation in crates/ci-ops. |

## Retired in RCP-11 (80 files, 28,739 lines)

| Retired path | Lines | Original class | Replacement | Owner |
| --- | ---: | --- | --- | --- |
| `.agents/skills/actions-to-tix/scripts/convert.py` | 604 | `modular-rust-crate` | crates/ci-ops (tix ci convert) | RCP-08 |
| `.agents/skills/actions-to-tix/scripts/test_convert.py` | 486 | `test-only-harness` | crates/ci-ops tests (retain temporarily until RCP-11) | RCP-11 |
| `.devcontainer/tix-worker/harness.py` | 125 | `modular-rust-crate` | crates/plugin-harness | RCP-06, RCP-07 |
| `.devcontainer/tix-worker/placement.py` | 26 | `wasm-shared-crate` | crates/config-core | RCP-02, RCP-07, RCP-09 |
| `.devcontainer/tix-worker/receipt.py` | 123 | `modular-rust-crate` | crates/plugin-sandbox-devcontainer | RCP-07 |
| `.devcontainer/tix-worker/subscription.py` | 436 | `modular-rust-crate` | crates/plugin-sandbox-devcontainer | RCP-07 |
| `.devcontainer/tix-worker/test_canary.py` | 62 | `test-only-harness` | crates/plugin-sandbox-devcontainer tests (retire after Rust parity in RCP-11) | RCP-11 |
| `.devcontainer/tix-worker/test_config.py` | 36 | `test-only-harness` | crates/plugin-sandbox-devcontainer tests (retire after Rust parity in RCP-11) | RCP-11 |
| `.devcontainer/tix-worker/test_dispatch.py` | 188 | `test-only-harness` | crates/plugin-sandbox-devcontainer tests (retire after Rust parity in RCP-11) | RCP-11 |
| `.devcontainer/tix-worker/test_harness.py` | 277 | `test-only-harness` | crates/plugin-sandbox-devcontainer tests (retire after Rust parity in RCP-11) | RCP-11 |
| `.devcontainer/tix-worker/test_placement.py` | 44 | `test-only-harness` | crates/plugin-sandbox-devcontainer tests (retire after Rust parity in RCP-11) | RCP-11 |
| `.devcontainer/tix-worker/test_preflight.py` | 146 | `test-only-harness` | crates/plugin-sandbox-devcontainer tests (retire after Rust parity in RCP-11) | RCP-11 |
| `.devcontainer/tix-worker/test_receipt.py` | 102 | `test-only-harness` | crates/plugin-sandbox-devcontainer tests (retire after Rust parity in RCP-11) | RCP-11 |
| `.devcontainer/tix-worker/test_subscription.py` | 140 | `test-only-harness` | crates/plugin-sandbox-devcontainer tests (retire after Rust parity in RCP-11) | RCP-11 |
| `.github/scripts/tix_release_prepare.py` | 1183 | `modular-rust-crate` | crates/ci-ops | RCP-08 |
| `.github/scripts/tix_release_publish.py` | 1420 | `modular-rust-crate` | crates/ci-ops | RCP-08 |
| `.github/scripts/tix_shadow_gate.py` | 404 | `modular-rust-crate` | crates/ci-ops | RCP-08 |
| `deploy/cloudflare/credentials.py` | 296 | `modular-rust-crate` | crates/plugin-cloud-cloudflare | RCP-07 |
| `deploy/cloudflare/discovery.py` | 88 | `modular-rust-crate` | crates/plugin-cloud-cloudflare | RCP-07 |
| `deploy/cloudflare/tests/test_credentials.py` | 141 | `test-only-harness` | crates/plugin-cloud-cloudflare & crates/ontology-ops tests (retire in RCP-11) | RCP-11 |
| `deploy/cloudflare/tests/test_discover.py` | 130 | `test-only-harness` | crates/plugin-cloud-cloudflare & crates/ontology-ops tests (retire in RCP-11) | RCP-11 |
| `deploy/cloudflare/tests/test_write_budget.py` | 123 | `test-only-harness` | crates/plugin-cloud-cloudflare & crates/ontology-ops tests (retire in RCP-11) | RCP-11 |
| `deploy/cloudflare/write_budget.py` | 257 | `modular-rust-crate` | crates/plugin-cloud-cloudflare | RCP-07 |
| `deploy/hourly-build-check/cron-check.py` | 21 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/hourly-build-check/install.py` | 187 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/hourly-build-check/native_pool.py` | 1604 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/hourly-build-check/retrospective_report.py` | 465 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/hourly-build-check/retrospective_wake.py` | 377 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/hourly-build-check/watchdog-crontab.py` | 88 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/enroll-monitor.py` | 51 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/install-builder-roster.py` | 236 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/install-detached-reassignment.py` | 227 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/install-detached-reviewer.py` | 149 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/install-held-provider-alias.py` | 371 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/install-held-provider.py` | 235 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/install-provider-capacity.py` | 154 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/install-retained-admission.py` | 117 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/install-retained-heartbeat.py` | 106 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/install-review-timeout.py` | 150 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/preflight-review-artifact.py` | 54 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/preflight-reviewer-registration.py` | 71 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `deploy/native-pool/setup-phase.py` | 54 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `docs/ci-migration/baseline.py` | 142 | `modular-rust-crate` | crates/ci-ops | RCP-08 |
| `docs/ci-migration/checks.py` | 1872 | `modular-rust-crate` | crates/ci-ops + schemas/ci-migration/v1/checks-catalog.json | RCP-08 |
| `docs/ci-migration/evidence.py` | 550 | `modular-rust-crate` | crates/ci-ops | RCP-08 |
| `docs/ci-migration/images.py` | 840 | `modular-rust-crate` | crates/ci-ops + schemas/ci-migration/v1/image-policy.json | RCP-08 |
| `docs/ci-migration/inventory.py` | 82 | `modular-rust-crate` | crates/ci-ops + schemas/ci-migration/v1/source-contract.json | RCP-08 |
| `docs/ci-migration/parity.py` | 1533 | `modular-rust-crate` | crates/ci-ops | RCP-08 |
| `docs/ci-migration/prepare_profile.py` | 161 | `modular-rust-crate` | crates/ci-ops + schemas/ci-migration/v1/prepare-profile.json | RCP-08 |
| `docs/ci-migration/publish_profile.py` | 316 | `modular-rust-crate` | crates/ci-ops + schemas/ci-migration/v1/publish-profile.json | RCP-08 |
| `docs/ci-migration/report.py` | 122 | `modular-rust-crate` | crates/ci-ops | RCP-08 |
| `docs/ci-migration/test_baseline.py` | 93 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_checks.py` | 552 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_claims.py` | 116 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_event.py` | 536 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_evidence.py` | 368 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_images.py` | 894 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_inventory.py` | 25 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_observations.py` | 109 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_parity.py` | 607 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_prepare_preview.py` | 1717 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_publish_migration.py` | 1244 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_report.py` | 208 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_shadow.py` | 46 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `docs/ci-migration/test_shadow_gate.py` | 571 | `test-only-harness` | crates/ci-ops tests (retire after Rust parity in RCP-11) | RCP-11 |
| `integrations/agent-turn/scripts/ontology-merge-preview.py` | 153 | `modular-rust-crate` | crates/ontology-ops | RCP-05, RCP-08 |
| `integrations/native-pool/held_provider.py` | 259 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/historical_activity_review.py` | 257 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/install_observer_sweep.py` | 195 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/observer_sweep.py` | 214 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/project-routing-listener.py` | 547 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/retained_admission.py` | 388 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/retrospective_findings.py` | 423 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/retrospective_history.py` | 370 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/retrospective_measure.py` | 350 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/retrospective_review.py` | 205 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/review_artifact.py` | 81 | `modular-rust-crate` | crates/pool-ops | RCP-08, RCP-13 |
| `integrations/native-pool/slot2_operator.py` | 396 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/native-pool/slot2_qualification.py` | 478 | `modular-rust-crate` | crates/pool-ops | RCP-08 |
| `integrations/queue-watcher/test_watcher.py` | 165 | `test-only-harness` | crates/ci-ops tests (retire in RCP-11) | RCP-11 |
