# Modular Rust, WASM, and plugin architecture (`rust-cli-platform-v2`)

This document is the ratified architecture for phase `rust-cli-platform-v2` (task `RCP-01`, `plan-d2c681b2c9d46845baf36f6cb2266ee034a540a3db8a83df175d58a111fdcdd0`).
It records the target crate boundaries, WebAssembly (`wasm32-unknown-unknown`) sharing model, central configuration layout, uniform plugin contract, unified reviewer listener, Lean 4 drift checks, and migration wave plan.

## 1. Purpose and baseline

This design builds directly on commit `0890262254ee75326bd3cd847255fb1b216b4a2e` (`origin/main`) and the work completed for `finding-b4456d58d07c736925190b65962648f68b98e1af8ecfb5230c3bf81f15ffe039`:

- PR #788 (`ded5c313499803db37b0d257e88719197be98862`) added the WASM-compatible `crates/code-search` crate, indexed active RDF revisions in unified search, and doubled single-stage specification limits to 20,480 statements / 5 MiB / 128 parts.
- PR #789 (`0890262254ee75326bd3cd847255fb1b216b4a2e`) added comparative search benchmarks, bounded privacy-safe telemetry, and the self-stopping search improver agent configured by `.tixology/code-search.json`.

The complete audit of all **210** tracked non-QA Python files (**63,463** lines at RCP-01 baseline `0890262254ee75326bd3cd847255fb1b216b4a2e`; **63,604** lines at RCP-11 PR base `641a2bb01249ed08c7d2b79ce225f72f00a9109d`) is in [python-migration-inventory.md](python-migration-inventory.md) and [python-migration-inventory.json](python-migration-inventory.json).
In `RCP-11`, **1** Python script with verified full Rust CLI parity (`integrations/agent-turn/scripts/ontology-merge-preview.py`, **153** lines, replaced by `tix ontology merge-preview` with `qa/test_ontology_merge_preview.py` passing 9/9 verbatim) was retired, leaving **209** tracked non-QA Python files (**63,451** lines; -1 file / -153 lines vs. `641a2bb0`).
In `pcr-03-native-pool-hourly-cli` (PR #806, merged as `307e6aa36bbf76106de3bc593b5e3f1617f05d7a`), **6** additional Python scripts (**651** lines: `watchdog-crontab.py`, `enroll-monitor.py`, `setup-phase.py`, `historical_activity_review.py`, `migration_inventory.py`, `migration_stage.py`) were retired after full Rust CLI parity verification, leaving **203** tracked non-QA Python files (**62,800** lines; **7** retired / **804** lines total).
In `pcr-04-cloud-sandbox-cli-wrappers`, **14** additional Python scripts and tests (**2,240** lines) were retired after exposing hardened `tix cloudflare` and `tix devcontainer` CLI subcommands (with `.devcontainer/tix-worker/test_harness.py` retained at **166** lines of pure `harness.py` unit tests while `harness.py` stays on disk for `retrospective_review.py`), leaving **189** tracked non-QA Python files (**60,449** lines; **21** retired / **3,044** lines total).
**76** of those **189** remaining entries are tracked for future parity retirement in phase `python-cli-parity-retirement` (`p=90`, gated on `RCP-12`: `pcr-01-release-shadow-ci-cli` 30, `pcr-02-actions-converter-cli` 2, `pcr-03-native-pool-hourly-cli` 44, `pcr-04-cloud-sandbox-cli-wrappers` 0); the other **113** remain for active CI workflows, `deploy.sh`/`setup.sh`, the embedded Codex release selector, active `agent-turn@tixology` hooks, and differential parity harnesses.

| Classification | Baseline (`08902622`) | Remaining (`pcr-04`) | Migration target |
| --- | ---: | ---: | --- |
| `modular-rust-crate` | 139 | 127 | Native Rust crates behind thin CLI entrypoints (remaining files back live CI, hooks, deploy, runbooks, QA suites, or await `pcr-01`..`pcr-03` parity) |
| `wasm-shared-crate` | 7 | 6 | Pure crates compiled for native CLI and `crates/dashboard-web` (native host IO split to Layer 2) |
| `external-schema-config` | 0 | 0 | Pure versioned JSON or TOML schema data (no Python file is data-only; executable files pair schemas under `modular-rust-crate`) |
| `test-only-harness` | 64 | 56 | Tests, fixtures, vector generators, and offline checks (never production runtime) |

The phase definitions are recorded in [rust-cli-platform-phase.json](../plans/rust-cli-platform-phase.json) (covering `RCP-01`..`RCP-12`); `RCP-13` was tracked separately as ticket `plan-d7b023ff85d7f9e5ed4b4437318049fbbf2da22e54c7a6fde8e21c052415ef33`.
`RCP-01` through `RCP-13` are shipped. `RCP-12` completes the final ontology reconciliation, Lean 4 drift audit, and phase closeout.

## 2. Four-layer crate architecture

Organize workspace crates into four strict dependency layers.
Lower layers must never depend on higher layers.

```mermaid
flowchart TD
    L4["Layer 4: Thin entrypoints, servers, and targets<br/>crates/cli, crates/dashboard-web, crates/worker, crates/native, crates/workflow-lean"]
    L3["Layer 3: Uniform plugin adapters<br/>crates/plugin-harness, crates/plugin-cloud-gcp, crates/plugin-cloud-cloudflare,<br/>crates/plugin-sandbox-devcontainer, crates/plugin-sandbox-localvm, crates/plugin-sandbox-kubernetes"]
    L2["Layer 2: Native runtime and operations<br/>crates/turn-runtime, crates/ci-ops, crates/ontology-ops, crates/pool-ops,<br/>existing crates/agent-*"]
    PS["Portable server core (native + WASM)<br/>crates/domain, crates/ticket-archive (shared by crates/worker and crates/native)"]
    L1["Layer 1: WASM-shared pure crates (wasm32-unknown-unknown + native)<br/>tixology (root), crates/identity, crates/ontology, crates/code-search, crates/workflow,<br/>crates/config-core, crates/plugin-sdk, crates/turn-policy"]

    L4 --> L3
    L4 --> L2
    L4 --> PS
    L4 --> L1
    L3 --> L2
    L3 --> L1
    L2 --> L1
    PS --> L1
```

### Layer 1: WASM-shared pure crates

- Existing crates: `tixology` (root crate, required by `crates/ontology`'s `navigation` feature), `crates/identity`, `crates/ontology`, `crates/code-search`, `crates/workflow`.
- New crates:
  - `crates/config-core` (`RCP-02`): central config schema types, precedence merge, placement rules, and validation.
  - `crates/plugin-sdk` (`RCP-03`): uniform `PluginManifest` v1 types, trait contracts, provider evidence model, and conformance specs.
  - `crates/turn-policy` (`RCP-05`): pure signed `path-policy-v1` evaluation, `execution-brief-v1` verification, and role guidance projection (locked fsynced `Ledger`, signed policy fetch, and Git subprocesses live in Layer 2 `crates/turn-runtime`).
- Rule: Keep `default = []` free of OS, filesystem, process, and network APIs so every Layer 1 crate compiles cleanly for `wasm32-unknown-unknown`. Gate native host helpers behind `#[cfg(feature = "native")]`.
- Known current-state follow-ups:
  - `crates/workflow` currently fails standalone `wasm32-unknown-unknown` checks because `oxrdf` pulls in `getrandom` without `wasm_js` (it compiles through `crates/domain`, which enables that feature).
  - `crates/code-search` currently gates its native cache by `target_arch` rather than `#[cfg(feature = "native")]`.

### Portable server core (`crates/domain`, `crates/ticket-archive`)

- `crates/domain` and `crates/ticket-archive` compile for both native (`crates/native`) and WASM (`crates/worker`), sharing storage, authority, RDF indexing, queue domain logic, and ticket archive handling above Layer 1 and below Layer 4 server binaries. `crates/domain` has a non-optional dependency on `tixology-ticket-archive`, and `crates/worker` also depends on it directly (with `getrandom/wasm_js`).

### Layer 2: Native runtime and operations crates

- Existing crates: `crates/agent-provider`, `crates/agent-cloud`, `crates/agent-localvm`, `crates/agent-kubernetes`, `crates/agent-pool`, `crates/agent-adapters`, `crates/agent-session`, `crates/agent-supervisor`, `crates/agentd` (plus supporting `crates/agent-*` helper crates).
- New crates:
  - `crates/turn-runtime` (`RCP-05`): hook dispatch, lease heartbeat, bound activity capture, intake, notifications, stop supervision, and `path_policy` on-disk `Ledger` / subprocess IO.
  - `crates/ci-ops` (`RCP-08`): CI driver, shadow gates, release preparation/publication, `actions-to-tix` conversion, image build pipeline, baseline/report evidence helpers, bridge plugins, and unified listener engine (`RCP-13`).
  - `crates/ontology-ops` (`RCP-08`): batch Dev publication, signed RDF transport, worktree/Git ontology IO, ontology merge preview, and sync client.
  - `crates/pool-ops` (`RCP-08`): native pool supervision, slot admission (`builder_roster`), alias policy enforcement (`held_alias_policy`), custody fence qualification (`slot2_qualification`), hourly observer checks, rollout, standby workers, and custody installers.
- Rule: Compose existing `crates/agent-*` crates behind Layer 3 plugin traits rather than rewriting them. Overlapping helper-crate consolidation was not performed in `RCP-11` and remains a deferred follow-up (separate from `pcr-01`..`pcr-04`, which track Python CLI parity and retirement).

### Layer 3: Uniform plugin adapter crates

- `crates/plugin-harness` (`RCP-06`): `agy`, `claude`, `codex` (including mutable locked `codex_release_registry` lifecycle and release verification), and `opencode` adapters.
- `crates/plugin-cloud-gcp` and `crates/plugin-cloud-cloudflare` (`RCP-07`): cloud provider adapters composing `tixology_agent_provider::Adapter` and `tixology_agent_cloud::CloudApi`.
- `crates/plugin-sandbox-devcontainer`, `crates/plugin-sandbox-localvm`, and `crates/plugin-sandbox-kubernetes` (`RCP-07`): sandbox adapters composing Podman, `Hypervisor`, and `KubernetesApi`.
- Event bridge adapters (`github-events`, `beads-sync`, `queue-watcher`) live as modules in `crates/ci-ops` (`RCP-08`) and implement `BridgePlugin`.

### Layer 4: Thin entrypoints, servers, and web targets

- `crates/cli`: argument parsing, signer selection, and output formatting only. Route domain logic to Layers 1–3, and inject Layer 3 `plugin-sdk` trait implementations into Layer 2 engines (including `crates/ci-ops` for `RCP-13`).
- `crates/dashboard-web`: browser WebAssembly host sharing Layer 1 crates with `crates/cli`.
- `crates/worker`: Cloudflare Worker server runtime hosting the API and bundled dashboard assets (depends on `crates/domain`).
- `crates/native`: native SQLite server runtime (depends on `crates/domain`).
- `crates/workflow-lean`: offline Lean 4 model generator and drift proof verifier (`RCP-04`, `RCP-12`).

## 3. WebAssembly sharing with `crates/dashboard-web`

Compile every Layer 1 crate for `wasm32-unknown-unknown` with `--no-default-features` and explicit pure features.
Keep `crates/dashboard-web` organized into three deferred WebAssembly modules:

| Module | Output binary | Shared Layer 1 crates | Responsibilities |
| --- | --- | --- | --- |
| `auth` | `auth_bg.wasm` | `crates/identity` | Canonical request signing, BIP-340 keys, wrapped origin storage |
| `graph` | `graph_bg.wasm` | `crates/ontology`, `crates/code-search` | Phase graph projection and code search query tokenization |
| `platform` (`RCP-09`) | `platform_bg.wasm` | `crates/config-core`, `crates/plugin-sdk`, `crates/turn-policy` | Central config validation, plugin manifest inspection, and path-policy evaluation |

### WASM ABI and budget rules

1. Exchange canonical UTF-8 JSON strings across the `wasm-bindgen` boundary.
2. Enforce the 64 KiB response/input ceiling on browser policy, config, and graph payloads where applicable.
3. Return structured error objects matching the CLI exit/error schema so CLI and web UI render identical diagnostics.
4. Measure raw and gzipped bundle sizes and load times in `RCP-09`. Do not duplicate validation logic in JavaScript or Python.
5. Run parity unit tests comparing native CLI outputs with `wasm32-unknown-unknown` outputs for the same JSON fixtures.

## 4. Central configuration layout and external versioned schemas

Replace scattered environment variables, hardcoded script constants, and ad-hoc roster files with one central configuration model (`RCP-02`).

### Configuration files and precedence

- Repository defaults: `.tixology/config.toml` (versioned in Git, no secrets).
- Host/operator overlay: `~/.config/tixology/config.toml` (private permissions `0600`, machine-local overrides).
- Deterministic precedence order (highest to lowest):
  1. Explicit CLI flag
  2. Host/operator overlay (`~/.config/tixology/config.toml`)
  3. Repository defaults (`.tixology/config.toml`)
  4. External schema default

### Central TOML sections

```toml
schema_version = 1

[agents]
default_harness = "codex"
default_count = 1
max_count = 8

[agents.profiles.builder]
harness = "codex"
model = "configured-default"
args = []
orchestrator = "native-pool"

[placement]
default = "local"
allowed = ["local", "devcontainer", "localvm", "kubernetes", "gcp"]

[clouds.gcp]
enabled = false
project_id = "placeholder-project"
region = "us-central1"
secret_ref = "secret://clouds/gcp/default"

[clouds.cloudflare]
enabled = true
account_ref = "secret://clouds/cloudflare/account"

[sandboxes.devcontainer]
image_digest = "sha256:placeholder"

[sandboxes.localvm]
profile = "default"

[sandboxes.kubernetes]
namespace = "tix-workers"

[listeners.ci]
enabled = true
max_slots = 1
placement = "devcontainer"

[listeners.review]
enabled = true
harness = "claude"
mode = "auto"
placement = "local"
signer_ref = "secret://roles/reviewer"

[plugins]
enabled = ["agy", "claude", "codex", "opencode", "cloudflare", "devcontainer", "github-events"]
```

- Secret fields must use secret references (`secret://...`) resolved at runtime. Never store inline tokens or private keys in `.tixology/config.toml`.
- `.tixology/code-search.json` remains supported for search telemetry and improver settings, or folds under `[search]` when `RCP-02` defines migration compatibility.

### External versioned schemas (`schemas/`)

- `schemas/central-config/v1/schema.json`: validates `.tixology/config.toml` and host overlays.
- `schemas/plugin-manifest/v1/schema.json`: validates every `plugin.toml` manifest.
- `schemas/harness-mappings/v1/{agy,claude,codex,opencode}.json`: externalized event names, tool names, hook timeouts, and output envelopes.
- `schemas/plugins/codex-releases.v1.json`: immutable Codex release digest data consumed by `crates/plugin-harness` (the mutable locked reserve/bind/reject/retire/collect lifecycle from `codex_release_registry.py` moves into `crates/plugin-harness`, not JSON).
- `schemas/ci-migration/v1/*.json`: CI workflow catalog, image policy data, prepare/publish profiles, and source contract consumed by `crates/ci-ops` (executable image builds and process supervision from retired `docs/ci-migration/images.py` moved into `crates/ci-ops`).

## 5. Unified plugin architecture

Every coding harness, cloud provider, sandbox runtime, and event bridge is a Tix plugin with one manifest schema, one lifecycle contract, one preflight pattern, and one conformance suite (`RCP-03`).

### Supported plugin inventory

| Kind | Plugin IDs | Target crate |
| --- | --- | --- |
| `harness` | `agy`, `claude`, `codex`, `opencode` | `crates/plugin-harness` (`RCP-06`) |
| `cloud` | `gcp`, `cloudflare` | `crates/plugin-cloud-gcp`, `crates/plugin-cloud-cloudflare` (`RCP-07`) |
| `sandbox` | `devcontainer`, `localvm`, `kubernetes` | `crates/plugin-sandbox-devcontainer`, `crates/plugin-sandbox-localvm`, `crates/plugin-sandbox-kubernetes` (`RCP-07`) |
| `bridge` | `github-events`, `beads-sync`, `queue-watcher` | `crates/ci-ops` (`RCP-08`) |

### Standard plugin directory layout

```text
plugins/
  _template/                  # Copy this directory to create a new plugin (RCP-10)
  harness/
    agy/
    claude/
    codex/
    opencode/
  cloud/
    gcp/
    cloudflare/
  sandbox/
    devcontainer/
    localvm/
    kubernetes/
  bridge/
    github-events/
    beads-sync/
    queue-watcher/
```

Each plugin directory contains:

- `plugin.toml`: manifest conforming to `schemas/plugin-manifest/v1/schema.json` (ID, kind, version, capabilities, required config keys, secret references, supported platforms).
- `schema.json`: plugin-specific config extension validated by `crates/config-core`.
- `SKILL.md`: standardized skill covering common usage, configuration keys, preflight checks, and troubleshooting (`RCP-10`).
- `mappings/`: externalized versioned event, tool, or profile mapping tables.
- `conformance/`: declarative happy-path, refusal, replay, and cleanup fixtures.

### Core Rust trait contracts (`crates/plugin-sdk`)

```rust
pub trait TixPlugin {
    fn manifest(&self) -> &PluginManifest;
    fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError>;
    fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError>;
    fn health(&self) -> HealthStatus;
    fn shutdown(&mut self) -> Result<(), PluginError>;
}

pub trait HarnessPlugin: TixPlugin {
    fn event_mapping(&self) -> &HarnessEventMapping;
    fn render_hook_config(&self, config: &PluginConfig) -> Result<HookBundle, PluginError>;
    fn launch_command(&self, spec: &TurnLaunchSpec) -> Result<LaunchPlan, PluginError>;
}

pub trait CloudPlugin: TixPlugin {
    // Composes tixology_agent_provider::Adapter and tixology_agent_cloud::CloudApi
    fn resolve_placement(&self, req: &PlacementRequest) -> Result<PlacementSpec, PluginError>;
    fn check_secret_refs(&self, refs: &[SecretRef]) -> Result<SecretReadiness, PluginError>;
}

pub trait SandboxPlugin: TixPlugin {
    // Composes Podman/devcontainer, tixology_agent_localvm::Hypervisor, or KubernetesApi
    fn prepare(&mut self, spec: &SandboxSpec) -> Result<SandboxHandle, PluginError>;
    fn exec(&mut self, handle: &SandboxHandle, cmd: &CommandSpec) -> Result<ExecReceipt, PluginError>;
    fn teardown(&mut self, handle: &SandboxHandle) -> Result<(), PluginError>;
}

pub trait BridgePlugin: TixPlugin {
    fn ingest(&mut self, event: &BridgeEnvelope) -> Result<BridgeDisposition, PluginError>;
    fn checkpoint(&self) -> Result<Option<String>, PluginError>;
}
```

### Shared conformance harness contract

Every plugin must pass the reusable conformance harness (`RCP-03`) for:

1. Manifest and config schema validation (valid input passes; unknown or missing fields fail closed).
2. Happy-path lifecycle (`preflight` -> execute -> `health` -> `shutdown` / `teardown`).
3. Fail-closed refusal on invalid permissions, missing secret references, or stale revisions.
4. Disconnect, timeout, and duplicate-delivery replay with single-effect semantics.
5. Deterministic cleanup leaving zero stray processes, containers, or temp directories.

## 6. Unified listener and reviewer execution (`RCP-13`)

Ticket review uses the **same listener, dispatch, lease/receipt, and plugin execution engine** as CI listeners (`crates/ci-ops`).
Do not create a separate review-only runner architecture.

- Central configuration (`[listeners.review]`) selects the reviewer `harness` plugin, model, arguments (for example, local Claude Code in auto mode is purely a config selection), and placement (`local`, `devcontainer`, `localvm`, `kubernetes`, or `gcp`). Layer 4 (`crates/cli`) injects Layer 3 `HarnessPlugin` implementations into Layer 2 `crates/ci-ops` via `crates/plugin-sdk` traits so Layer 2 never depends on Layer 3.
- The listener claims or leases review work using the exact same receipt and replay protocol as CI jobs.
- Every review produces a canonical JSON record containing:
  - Structured verdict (`approved`, `changes_requested`, `inconclusive`, or `execution_failure`).
  - Blocking and advisory findings with exact file/line references.
  - Exact CLI/plugin invocation metadata (plugin ID, plugin version, config digest, harness command shape, model, and source commit SHA; secrets redacted).
- The listener signs the canonical digest deterministically so local and cloud executions produce verifiable, replay-safe signed results.
- Conformance tests verify deterministic signing, replay idempotency, refusal handling, and plugin swappability across at least two harness plugins on both SQLite and local `workerd`.

## 7. Lean 4 ontology-to-code drift proofs (`RCP-04`, `RCP-12`)

Extend `crates/workflow-lean` (pinned Lean 4.36.0) beyond workflow transition selectors to detect drift across specifications, schemas, plugins, skills, and Rust/WASM implementations:

1. Export a deterministic canonical IR from:
   - `docs/ontology/` (`specification`, `vocabulary`, `history`)
   - `schemas/central-config/v1/schema.json` and `schemas/plugin-manifest/v1/schema.json`
   - `plugins/<kind>/<name>/plugin.toml` and `SKILL.md` presence
   - Rust plugin and config registries
2. Verify Lean 4 invariants proving that:
   - Every registered plugin declares a valid manifest and required config keys; `SKILL.md` presence is phased in (warning/opt-in in `RCP-04`, enforced for every harness, cloud, sandbox, and bridge plugin once `RCP-10` ships or as each plugin ships its own skill).
   - Every central config field referenced by a plugin exists in the versioned schema.
   - Every capability linked to a plugin or hook in `docs/ontology/` maps to a registered implementation symbol.
3. Add negative conformance tests asserting that simulated drift (missing `SKILL.md`, mismatched config key, or unregistered hook/capability) causes the gate to fail deterministically.
4. Run the Lean ontology-drift gate automatically in CI on affected changes.

## 8. Target repository directory structure

### Crate and plugin naming and ownership convention

Follow these rules for every crate, plugin, and compatibility directory:

- **Layer 1 pure/WASM crates**: name `crates/<domain>/` with package name `tixology-<domain>` (for example, `config-core`, `plugin-sdk`, `turn-policy`, `code-search`, `ontology`, `identity`, `workflow`). Keep `default = []` free of OS, filesystem, process, and network APIs.
- **Portable server core**: `crates/domain/` and `crates/ticket-archive/` compile for both native (`crates/native`) and WASM (`crates/worker`).
- **Layer 2 native runtime and operations**: name `crates/<domain>-ops/` or `crates/<domain>-runtime/` (`turn-runtime`, `ci-ops`, `ontology-ops`, `pool-ops`). Existing `crates/agent-*` crates form the managed-service substrate composed by Layer 3 adapters and stay in place to preserve `Makefile` and `qa/test_split_qa.py` conformance targets.
- **Layer 3 plugin adapters**: name `crates/plugin-harness/` for all four coding harnesses (`agy`, `claude`, `codex`, `opencode`), and `crates/plugin-<kind>-<id>/` (`tixology-plugin-<kind>-<id>`) for each cloud (`gcp`, `cloudflare`) and sandbox (`devcontainer`, `localvm`, `kubernetes`) adapter. Event bridge plugins (`github-events`, `beads-sync`, `queue-watcher`) live as modules in `crates/ci-ops/src/bridges/`.
- **Layer 4 entrypoints and verifiers**: `crates/cli/`, `crates/dashboard-web/`, `crates/worker/`, `crates/native/`, and `crates/workflow-lean/`.
- **Plugin directories**: store every plugin under `plugins/<kind>/<id>/` with `plugin.toml`, `schema.json`, `SKILL.md`, `mappings/`, and `conformance/`. Copy `plugins/_template/` to add a new plugin.
- **Legacy compatibility directories and inline Python**: `integrations/` and `deploy/` retain only the scripts still required by live CI workflows, `deploy.sh`/`setup.sh`, embedded Codex release selection (`crates/cli/src/codex_release.rs`), active `agent-turn@tixology` hooks, and differential parity harnesses. Inline Python helpers remain temporarily inside `setup.sh` (Codex hook readiness/release verification) and `deploy/cloudflare/deploy.sh` (Terraform state migration and cold-root checks) until full shell-to-CLI cutover in a follow-up wave.

```text
.tixology/
  config.toml                 # Central repo defaults (RCP-02)
  code-search.json            # Search telemetry and improver config (PR #789)
schemas/
  central-config/v1/
  plugin-manifest/v1/
  harness-mappings/v1/
  plugins/
  ci-migration/v1/
plugins/
  _template/
  harness/{agy,claude,codex,opencode}/
  cloud/{gcp,cloudflare}/
  sandbox/{devcontainer,localvm,kubernetes}/
  bridge/{github-events,beads-sync,queue-watcher}/
crates/
  config-core/                # Layer 1 (WASM + native)
  plugin-sdk/                 # Layer 1 (WASM + native)
  turn-policy/                # Layer 1 (WASM + native)
  code-search/                # Layer 1 (WASM + native, shipped PR #788)
  ontology/                   # Layer 1 (WASM + native)
  identity/                   # Layer 1 (WASM + native)
  workflow/                   # Layer 1 (WASM + native)
  domain/                     # Portable server core (native + WASM)
  ticket-archive/             # Portable server core (native + WASM)
  turn-runtime/               # Layer 2
  ci-ops/                     # Layer 2 (includes bridge plugins and RCP-13 reviewer listener)
  ontology-ops/               # Layer 2
  pool-ops/                   # Layer 2
  plugin-harness/             # Layer 3
  plugin-cloud-gcp/           # Layer 3
  plugin-cloud-cloudflare/    # Layer 3
  plugin-sandbox-devcontainer/# Layer 3
  plugin-sandbox-localvm/     # Layer 3
  plugin-sandbox-kubernetes/  # Layer 3
  cli/                        # Layer 4 (thin CLI entrypoint; injects Layer 3 plugins into Layer 2)
  dashboard-web/              # Layer 4 (WASM browser client)
  worker/                     # Layer 4 (Cloudflare Worker server)
  native/                     # Layer 4 (native SQLite server)
  workflow-lean/              # Layer 4 (Lean 4 proofs and drift gate)
docs/
  architecture/
    rust-cli-platform-v2.md
    python-migration-inventory.md
    python-migration-inventory.json
  ontology/
qa/
```

## 9. Migration wave map (`RCP-01` through `RCP-13`)

| Task | Scope | Key deliverables | Status |
| --- | --- | --- | --- |
| `RCP-01` | Audit and architecture | 210-file inventory (`JSON` + `MD`), ratified architecture doc, ontology update | Merged (`#790`) |
| `RCP-02` | Central config and schemas | `crates/config-core`, `.tixology/config.toml`, `schemas/central-config/v1/`, WASM validator, `qa/ci_qualification.py` + `RELEASE_INPUTS` crate list updates | Merged (`#791`) |
| `RCP-03` | Plugin SDK and conformance | `crates/plugin-sdk`, `schemas/plugin-manifest/v1/`, reusable conformance harness, `qa/ci_qualification.py` + `RELEASE_INPUTS` crate list updates | Merged (`#792`) |
| `RCP-04` | Lean ontology drift gate | `crates/workflow-lean` drift models, negative drift tests, CI gate (phased `SKILL.md` check) | Merged (`#793`) |
| `RCP-05` | Agent-turn runtime in Rust | `crates/turn-policy`, `crates/turn-runtime`, external harness event/tool mappings, `qa/ci_qualification.py` + `RELEASE_INPUTS` crate list updates | Merged (`#795`) |
| `RCP-06` | Unified harness plugins | `crates/plugin-harness`, `plugins/harness/{agy,claude,codex,opencode}/` | Merged (`#796`) |
| `RCP-07` | Cloud and sandbox plugins | `crates/plugin-cloud-*`, `crates/plugin-sandbox-*`, `plugins/{cloud,sandbox}/*/` | Merged (`#794`) |
| `RCP-08` | CI, ontology, and pool ops | `crates/ci-ops`, `crates/ontology-ops`, `crates/pool-ops`, bridge plugins | Merged (`#797`) |
| `RCP-09` | Web UI WASM integration | `platform_bg.wasm` in `crates/dashboard-web`, bundle budgets, CLI parity tests | Merged (`#798`) |
| `RCP-10` | Plugin docs and skills | Authoring guide, `plugins/_template/`, `SKILL.md` for every harness, cloud, sandbox, and bridge plugin | Merged (`#800`) |
| `RCP-11` | Retirement and benchmarks | Retire verified `ontology-merge-preview.py` (153 lines, 9/9 `tix ontology merge-preview` parity), retain un-migrated subsystems under `pcr-01`..`pcr-04`, document crate/plugin ownership convention, record clean parity & binary-size benchmarks | Merged (`#801`) |
| `RCP-12` | Final ontology and Lean audit | Full reconciliation across ontology, crates, schemas, plugins, skills, and Lean proofs | This change |
| `RCP-13` | Unified reviewer listener | Configurable review listener in `crates/ci-ops` (`plan-d7b023ff85d7f9e5ed4b4437318049fbbf2da22e54c7a6fde8e21c052415ef33`), deterministic signed verdicts and metadata | Merged (`#799`) |

## 10. Phase closeout summary (`RCP-12`)

Phase `rust-cli-platform-v2` (`RCP-01` through `RCP-13`) is complete.
All 12 built-in plugins, external schemas, shared WASM modules, Lean 4 drift proofs, and repository ontologies are aligned.

### Delivered crates by layer

- **Layer 1 (WASM-shared pure crates)**: `crates/config-core`, `crates/plugin-sdk`, `crates/turn-policy`, alongside `tixology` (root), `crates/identity` (extended with deterministic review record signing in `RCP-13`), `crates/ontology`, `crates/code-search` (PR `#788`), and `crates/workflow`.
- **Portable server core (native + WASM)**: `crates/domain` and `crates/ticket-archive`.
- **Layer 2 (native runtime and operations)**: `crates/turn-runtime`, `crates/ci-ops` (including bridge modules and the `RCP-13` unified review listener), `crates/ontology-ops`, and `crates/pool-ops`, composing existing `crates/agent-*`.
- **Layer 3 (uniform plugin adapters)**: `crates/plugin-harness`, `crates/plugin-cloud-gcp`, `crates/plugin-cloud-cloudflare`, `crates/plugin-sandbox-devcontainer`, `crates/plugin-sandbox-localvm`, and `crates/plugin-sandbox-kubernetes`.
- **Layer 4 (entrypoints, servers, web, and Lean)**: `crates/cli`, `crates/dashboard-web`, `crates/worker`, `crates/native`, and `crates/workflow-lean`.

### External versioned schemas and central config

- Configuration files: `.tixology/config.toml` and `.tixology/code-search.json`.
- Schemas under `schemas/`:
  - `schemas/central-config/v1/schema.json`
  - `schemas/plugin-manifest/v1/schema.json`
  - `schemas/harness-mappings/v1/{schema,agy,claude,codex,opencode}.json`
  - `schemas/profiles/v1/{schema,runtime-profiles}.json`
  - `schemas/plugins/codex-releases.v1.json`
  - `schemas/ci-migration/v1/{source-contract,image-policy,prepare-profile,publish-profile,checks-catalog}.json`

### WASM modules and exports (`crates/dashboard-web/src/lib.rs`)

- `auth_bg.wasm`: canonical request signing, BIP-340 keys, and wrapped origin storage (`crates/identity`).
- `graph_bg.wasm`: `phase_graph` and `tokenize_code_query` (`crates/ontology`, `crates/code-search`).
- `platform_bg.wasm` (deferred, 17 exports):
  - `config-core` (7): `validate_central_config`, `resolve_central_config`, `project_central_config`, `validate_harness_mapping`, `validate_runtime_profiles`, `admit_local_placement`, `central_config_schema`.
  - `plugin-sdk` (5): `validate_plugin_manifest_toml`, `validate_plugin_manifest_json`, `validate_plugin_registry_startup`, `project_plugin_registry`, `plugin_manifest_schema`.
  - `turn-policy` (5): `verify_execution_brief`, `evaluate_path_policy`, `classify_tool_access`, `project_role_guidance`, `resolve_hook_event`.

### Built-in plugins and standardized ASD-STE100 skills

All 12 built-in plugins live under `plugins/<kind>/<id>/`, with scaffold `plugins/_template/` and authoring guide [../plugins.md](../plugins.md):

- `harness` (4): `agy`, `claude`, `codex`, `opencode`.
- `cloud` (2): `gcp`, `cloudflare`.
- `sandbox` (3): `devcontainer`, `localvm`, `kubernetes`.
- `bridge` (3): `github-events`, `beads-sync`, `queue-watcher`.

Each built-in plugin declares `skill_path = "SKILL.md"` with five ordered ASD-STE100 headings (`Purpose`, `Common usage`, `Configuration keys`, `Preflight checks`, `Troubleshooting`).
All 12 plugins pass `tix plugin validate --require-enabled` and strict `workflow-lean verify-ontology-drift --require-plugin-skills --require-enabled-registered`.

### Benchmarks

- **Dashboard WASM** ([dashboard-web-wasm.md](../benchmarks/dashboard-web-wasm.md), `RCP-09`, commit `04dbcd50`):
  - Public shell: 9,583 B Brotli (budget 25,600 B).
  - Authorized startup JS: 16,805 B Brotli (budget 76,800 B).
  - `auth_bg.wasm`: 46,350 B Brotli (budget 51,200 B).
  - `platform.js`: 2,277 B Brotli (budget 10,240 B).
  - `platform_bg.wasm`: 230,401 B Brotli (budget 266,240 B).
  - Cold deferred load: 8.00 ms p50 / 8.60 ms p95 (budget 250 ms).
  - Warm operations: `<= 0.90 ms` p95 (budget 25 ms).
- **RCP-11 parity and binary size** ([rcp11-parity.md](../benchmarks/rcp11-parity.md), `RCP-11`, commit `d222f60c`, release `tix` 30,419,648 B raw / 12,614,081 B gzip):
  - Parity: 12/12 scenarios `ok`.
  - 6 `rcp08-ops` scenarios: 2.73x to 6.82x p50 speedup (4.02 to 13.01 ms Rust vs. 16.65 to 35.56 ms Python).
  - 6 `turn-hooks` scenarios: 1.38x to 2.22x p50 speedup (29.17 to 57.32 ms Rust vs. 64.81 to 98.05 ms Python).
- Earlier wave benchmarks remain archived in [turn-hooks.md](../benchmarks/turn-hooks.md) (`RCP-05`) and [rcp08-ops.md](../benchmarks/rcp08-ops.md) (`RCP-08`).

### Remaining Python scripts and follow-up phase

- Baseline (`08902622`): 210 tracked non-QA `.py` files / 63,463 lines (63,604 lines at `641a2bb0`).
- Retired in `RCP-11`: 1 verified script (`integrations/agent-turn/scripts/ontology-merge-preview.py`, 153 lines).
- Retired in `pcr-03` (PR #806, `307e6aa3`): 6 verified scripts (651 lines).
- Retired in `pcr-04`: 14 verified scripts and tests (2,240 lines; `test_harness.py` retained at 166 lines of pure `harness.py` tests).
- Remaining: **189 files / 60,449 lines** (`127 modular-rust-crate`, `6 wasm-shared-crate`, `0 external-schema-config`, `56 test-only-harness`).

## 11. Verification

- Run `cargo test --locked --manifest-path qa/Cargo.toml --test python_migration_inventory` to check inventory completeness, classifications, and architecture coverage.
- Run `cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology` to verify ontology links and statement limits.
- Run `cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml -- verify-ontology-drift --repo . --require-plugin-skills --require-enabled-registered --lean /path/to/lean` to replay the Lean 4 drift proofs with zero warnings.
- Run `cargo run --locked --manifest-path crates/cli/Cargo.toml --bin tix -- plugin validate --require-enabled` to validate all 12 built-in plugins against `.tixology/config.toml`.
