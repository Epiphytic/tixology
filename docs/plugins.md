# Unified plugin architecture and authoring guide

This document describes the v1 plugin manifest schema, Rust trait contracts, registry startup checks, conformance harness, WebAssembly sharing rules, and step-by-step authoring procedure for Tixology.

## Supported plugin kinds

Tixology models four integration types with one manifest schema and one base lifecycle contract:

- `harness`: coding harnesses (`agy`, `claude`, `codex`, `opencode`).
- `cloud`: cloud capacity providers (`gcp`, `cloudflare`).
- `sandbox`: execution sandboxes (`devcontainer`, `localvm`, `kubernetes`).
- `bridge`: external event bridges (`github-events`, `beads-sync`, `queue-watcher`).

## Built-in plugin catalog

All twelve built-in plugins declare `skill_path = "SKILL.md"` and ship a standardized five-section skill file:

| Kind | ID | Config section | Crate | Entrypoint | Skill file |
| --- | --- | --- | --- | --- | --- |
| `harness` | `agy` | `plugins.settings.agy` | `tixology-plugin-harness` | `register_agy_plugin` | [plugins/harness/agy/SKILL.md](../plugins/harness/agy/SKILL.md) |
| `harness` | `claude` | `plugins.settings.claude` | `tixology-plugin-harness` | `register_claude_plugin` | [plugins/harness/claude/SKILL.md](../plugins/harness/claude/SKILL.md) |
| `harness` | `codex` | `plugins.settings.codex` | `tixology-plugin-harness` | `register_codex_plugin` | [plugins/harness/codex/SKILL.md](../plugins/harness/codex/SKILL.md) |
| `harness` | `opencode` | `plugins.settings.opencode` | `tixology-plugin-harness` | `register_opencode_plugin` | [plugins/harness/opencode/SKILL.md](../plugins/harness/opencode/SKILL.md) |
| `cloud` | `gcp` | `clouds.gcp` | `tixology-plugin-cloud-gcp` | `register_plugin` | [plugins/cloud/gcp/SKILL.md](../plugins/cloud/gcp/SKILL.md) |
| `cloud` | `cloudflare` | `clouds.cloudflare` | `tixology-plugin-cloud-cloudflare` | `register_plugin` | [plugins/cloud/cloudflare/SKILL.md](../plugins/cloud/cloudflare/SKILL.md) |
| `sandbox` | `devcontainer` | `sandboxes.devcontainer` | `tixology-plugin-sandbox-devcontainer` | `register_plugin` | [plugins/sandbox/devcontainer/SKILL.md](../plugins/sandbox/devcontainer/SKILL.md) |
| `sandbox` | `localvm` | `sandboxes.localvm` | `tixology-plugin-sandbox-localvm` | `register_plugin` | [plugins/sandbox/localvm/SKILL.md](../plugins/sandbox/localvm/SKILL.md) |
| `sandbox` | `kubernetes` | `sandboxes.kubernetes` | `tixology-plugin-sandbox-kubernetes` | `register_plugin` | [plugins/sandbox/kubernetes/SKILL.md](../plugins/sandbox/kubernetes/SKILL.md) |
| `bridge` | `github-events` | `plugins.settings.github-events` | `tixology-ci-ops` | `register_github_events_plugin` | [plugins/bridge/github-events/SKILL.md](../plugins/bridge/github-events/SKILL.md) |
| `bridge` | `beads-sync` | `plugins.settings.beads-sync` | `tixology-ci-ops` | `register_beads_sync_plugin` | [plugins/bridge/beads-sync/SKILL.md](../plugins/bridge/beads-sync/SKILL.md) |
| `bridge` | `queue-watcher` | `plugins.settings.queue-watcher` | `tixology-ci-ops` | `register_queue_watcher_plugin` | [plugins/bridge/queue-watcher/SKILL.md](../plugins/bridge/queue-watcher/SKILL.md) |

## Directory layout

Store plugins under `plugins/<kind>/<id>/`.
Copy `plugins/_template/` to start a new plugin.

Each plugin directory contains:

- `plugin.toml`: manifest matching `schemas/plugin-manifest/v1/schema.json`.
- `schema.json`: optional plugin configuration schema validated at startup.
- `SKILL.md`: standardized operator and agent skill file.
- `mappings/`: external event, tool, or profile mapping files.
- `conformance/`: declarative scenario metadata (`scenarios.json`).

## Step-by-step plugin authoring guide

Follow these steps to add a minimal plugin from the scaffold template `plugins/_template/`.

### 1. Copy the template directory

Copy `plugins/_template/` to `plugins/<kind>/<id>/`.
Replace `<kind>` with `harness`, `cloud`, `sandbox`, or `bridge`.
Replace `<id>` with a lowercase ASCII identifier matching `^[a-z0-9][a-z0-9-]{0,62}$`.

```sh
cp -R plugins/_template plugins/harness/my-plugin
```

### 2. Update the manifest (`plugin.toml`)

Edit `plugins/<kind>/<id>/plugin.toml` and replace every placeholder field:

- Set `id` to the exact folder name `<id>`.
- Set `kind` to the exact parent folder name `<kind>`.
- Set `display_name` and `description` to concise text without inline secrets.
- Keep `skill_path = "SKILL.md"`.
- Set `capabilities` to include at least one namespace matching `<kind>`.
- Set `entrypoint.crate` and `entrypoint.symbol` to your Rust crate and exported registration function.
- Set `permissions` to the minimum required `filesystem`, `network`, `process_exec`, `env_read`, and `secret_scopes` values.
- Set `config.section` to `plugins.settings.<id>` (or the dedicated cloud or sandbox section).
- Set `config.required_keys`, `config.optional_keys`, and `config.secret_refs` to match `schema.json`.
- Set `ontology_capabilities` to existing `tx:` capability IRIs declared in `docs/ontology/specification/`.

### 3. Define the configuration schema (`schema.json`)

Edit `plugins/<kind>/<id>/schema.json` to describe every key listed in `plugin.toml`.
Update `$id` to `https://tixology.dev/plugins/<kind>/<id>/schema.json`.
Use only the supported Draft 2020-12 subset: `type`, `properties`, `required`, `additionalProperties` (boolean), `minLength`, `maxLength`, `minimum`, `maximum`, `pattern` (bounded pure-Rust subset), and `enum`.
Format every secret reference property as a `secret://...` pattern.

### 4. Add central configuration defaults

Add `<id>` to `[plugins].enabled` and add defaults under `[plugins.settings.<id>]` in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`).
Do not store inline tokens or passwords in TOML files.
If you add a new top-level section under `[clouds]` or `[sandboxes]`, update `schemas/central-config/v1/schema.json`, `crates/config-core/src/schema_contract.rs`, and `crates/config-core/src/model.rs` (`CloudsConfig` or `SandboxesConfig`, both with `deny_unknown_fields`) together.

### 5. Author the standardized skill file (`SKILL.md`)

Edit `plugins/<kind>/<id>/SKILL.md` in ASD-STE100 Simplified Technical English.
Keep these five H2 headings in exact order:

1. `## Purpose`
2. `## Common usage`
3. `## Configuration keys`
4. `## Preflight checks`
5. `## Troubleshooting`

List `config.section` and every backtick-quoted key from `required_keys`, `optional_keys`, and `secret_refs[].config_key`.
Include at least one `tix plugin ` command and state the `secret://` secret reference rule.
Avoid contractions and filler words in prose sentences.

### 6. Update mappings and conformance metadata

Replace placeholder entries in `mappings/` with any external event, tool, or profile tables.
Update `plugin_id` and `kind` in `conformance/scenarios.json`.
Keep all eight required conformance scenarios in `scenarios`.

### 7. Implement the Rust plugin and conformance test

Create or update the Rust crate named in `entrypoint.crate`.
Implement `TixPlugin`, the kind-specific trait (`HarnessPlugin`, `CloudPlugin`, `SandboxPlugin`, or `BridgePlugin`), and `ConformanceHooks`.
Export the registration function named in `entrypoint.symbol`.
Run the matching conformance runner (`run_harness_conformance`, `run_cloud_conformance`, `run_sandbox_conformance`, or `run_bridge_conformance`) in an integration test and assert all eight scenarios pass with `assert_conformance_passed`.

### 8. Wire CLI, release inputs, and ontologies

- Register the plugin in `crates/cli/src/plugin_cmd.rs` so `tix plugin list`, `tix plugin validate`, and `tix plugin resolve` recognize it.
- Update the `len() == 12` assertions in `crates/cli/src/plugin_cmd.rs` tests when you add a built-in plugin.
- If a Rust crate embeds plugin files with `include_str!`, list every embedded file path in `.github/scripts/release.py` (`RELEASE_INPUTS`) and `.github/scripts/test_release_inputs.py`.
- Add any new Rust crate to `qa/ci_qualification.py` and `Makefile` (`UNIT_CRATES`).
- Update `docs/ontology/specification/` and `docs/ontology/history/` with the new plugin files, capabilities, and verification links.

### 9. Run end-to-end verification

Run the commands below from the repository root:

```sh
tix plugin check-template --json
tix plugin list --json
tix plugin validate --plugins-dir plugins --no-overlay --require-enabled --json
tix plugin resolve --target <id> --no-overlay --json
cargo test --locked --manifest-path crates/plugin-sdk/Cargo.toml --features native --test scaffold_and_skills
cargo run --locked --manifest-path crates/workflow-lean/Cargo.toml --bin workflow-lean -- \
  verify-ontology-drift --repo . --require-plugin-skills --require-enabled-registered --lean "$TIX_WORKFLOW_LEAN"
```

Confirm zero diagnostics, zero warnings, and eight passing conformance scenarios before opening a pull request.

## Manifest schema

The Draft 2020-12 schema lives at `schemas/plugin-manifest/v1/schema.json`.
Every object sets `additionalProperties` to `false`.

Required top-level fields are:

- `schema_version`: integer `1`.
- `id`: lowercase ASCII identifier matching `^[a-z0-9][a-z0-9-]{0,62}$`.
- `kind`: `harness`, `cloud`, `sandbox`, or `bridge`.
- `version`: SemVer string (5 to 64 characters).
- `display_name` and `description`: bounded non-empty text.
- `entrypoint`: `crate`, `symbol`, and `execution_mode` (`in_process`, `subprocess`, or `wasm`).
- `platforms`: unique non-empty list of `macos`, `linux`, `windows`, or `wasm32`.
- `capabilities`: unique non-empty list containing at least one namespace matching the plugin `kind`.
- `permissions`: declared `filesystem`, `network`, `process_exec`, `env_read`, and `secret_scopes`.
- `config`: `section`, `required_keys`, `optional_keys`, `secret_refs`, and optional `schema_path`.
- `lifecycle`: timeouts (1 to 300 seconds), `supports_replay_idempotency`, and `supports_health_check`.

Do not place inline secrets in any manifest field or configuration value.
Use `secret://...` references validated by `crates/config-core`.
Error envelopes never echo rejected secret strings, secret-shaped keys, or raw deserialization inputs.

Rust-only invariants enforced beyond JSON Schema Draft 2020-12:

- `config.required_keys` and `config.optional_keys` must be disjoint.
- `config.secret_refs[].config_key` entries must be unique.
- Every `config.secret_refs[].default_ref` must fall within a declared `permissions.secret_scopes` prefix on a `/` segment boundary.
- All text fields are scanned for inline secret markers.
- Strict Rust/TOML integer decoding rejects floating-point tokens such as `10.0` for `schema_version` and lifecycle timeout fields.

## Rust trait contracts

`crates/plugin-sdk` (`tixology-plugin-sdk`) defines the base trait and four specialized traits:

- `TixPlugin`: `manifest`, `validate_config`, `preflight`, `health`, and `shutdown`.
- `HarnessPlugin`: `event_mapping`, `render_hook_config`, and `launch_command`.
- `CloudPlugin`: `resolve_placement` and `check_secret_refs`.
- `SandboxPlugin`: `prepare`, `exec`, and `teardown`.
- `BridgePlugin`: `ingest` and `checkpoint`.

`ProviderEvidence` records deterministic invocation metadata and rejects inline secrets before serialization.

## Registry startup validation

`PluginRegistry` rejects invalid manifests, unsupported plugin `schema.json` keywords, and duplicate plugin identifiers during registration.
`PluginRegistry::validate_startup` validates:

- Registered coverage for `plugins.enabled` when `require_enabled_registered` is `true`, using indexed paths (`plugins.enabled[0]`) without echoing raw plugin IDs.
- Platform compatibility with the host `StartupPolicy`.
- Permission ceiling compliance (`manifest.permissions` and every resolved `secret_ref` must fall within both declared `permissions.secret_scopes` and host policy limits).
- Presence of required configuration sections, required keys, and `secret_refs`. When an enabled plugin's config section is absent, it is validated as `{}` against its `schema.json`.
- Plugin `schema.json` supported validation subset: `type`, `properties`, `required`, `additionalProperties` (boolean), `minLength`, `maxLength`, `minimum`, `maximum`, `pattern` (bounded pure-Rust subset), and `enum`. Any unsupported keyword or pattern extension is rejected at registration time.

Native loading (`--features native`) reuses bounded `openat(O_NOFOLLOW | O_DIRECTORY)` step-by-step traversal from `crates/config-core`.
It refuses symlinks in parent directories as well as leaf files for `plugin.toml`, `schema_path`, `skill_path`, `mappings_dir`, and `conformance_dir`.
It fails when a declared `schema_path` is missing, skips `_template`, and requires directory `<kind>/<id>` to match `manifest.kind` and `manifest.id`.

## Reusable conformance harness

Use the shared conformance runners to verify every plugin kind consistently:

- `run_harness_conformance`
- `run_cloud_conformance`
- `run_sandbox_conformance`
- `run_bridge_conformance`

Every runner checks eight scenarios:

1. `manifest_validation`
2. `config_validation` (including inline-secret refusal with zero secret echoing)
3. `happy_path_lifecycle`
4. `refusal_invalid_permissions`
5. `refusal_missing_secret_ref`
6. `refusal_stale_revision`
7. `disconnect_timeout_and_replay` (single-effect semantics)
8. `deterministic_cleanup` (stopped state and zero leaked resources)

## CLI commands

Run the commands below from a repository checkout:

- `tix plugin check-template --json`: validate `plugins/_template/`.
- `tix plugin list --json`: list plugins discovered under `plugins/<kind>/<id>/`.
- `tix plugin validate --plugins-dir plugins --no-overlay --require-enabled --json`: validate manifests and startup bindings against `.tixology/config.toml`.
- `tix plugin resolve --target <id> --no-overlay --json`: resolve central configuration for a built-in plugin target (add `--profile <name>` or `--preset <name>` when supported).
- `tix plugin schema`: print the embedded Draft 2020-12 manifest JSON Schema.

Validation and input errors exit with code `2`.
Input/output errors exit with code `1`.

## WebAssembly sharing

`crates/plugin-sdk` builds with `default = []` for `wasm32-unknown-unknown` with no operating system, filesystem, process, or network APIs.
`crates/dashboard-web` enables `tixology-plugin-sdk` under the `platform` Cargo feature.
The JSON envelope boundary enforces a 64 KiB (`65536` byte) limit on inputs and outputs and caps error diagnostics at 64 entries with a `diagnostics_truncated` warning.
