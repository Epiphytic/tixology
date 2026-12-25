# Unified plugin architecture and SDK

This document describes the v1 plugin manifest schema, Rust trait contracts, registry startup checks, conformance harness, and WebAssembly sharing rules for Tixology.

## Supported plugin kinds

Tixology models four integration types with one manifest schema and one base lifecycle contract:

- `harness`: coding harnesses (`agy`, `claude`, `codex`, `opencode`).
- `cloud`: cloud capacity providers (`gcp`, `cloudflare`).
- `sandbox`: execution sandboxes (`devcontainer`, `localvm`, `kubernetes`).
- `bridge`: external event bridges (`github-events`, `beads-sync`, `queue-watcher`).

## Directory layout

Store plugins under `plugins/<kind>/<id>/`.
Copy `plugins/_template/` to start a new plugin.

Each plugin directory contains:

- `plugin.toml`: manifest matching `schemas/plugin-manifest/v1/schema.json`.
- `schema.json`: optional plugin configuration schema validated at startup.
- `SKILL.md`: starter operator and agent guide.
- `mappings/`: external event, tool, or profile mapping files.
- `conformance/`: declarative scenario metadata (`scenarios.json`).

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

Native loading (`--features native`) reuses bounded `openat(O_NOFOLLOW | O_DIRECTORY)` step-by-step traversal from `crates/config-core`, refuses symlinks in parent directories as well as leaf files for `plugin.toml`, `schema_path`, `skill_path`, `mappings_dir`, and `conformance_dir`, fails when a declared `schema_path` is missing, skips `_template`, and requires directory `<kind>/<id>` to match `manifest.kind` and `manifest.id`.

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
- `tix plugin validate --no-overlay --json`: validate manifests and startup bindings against `.tixology/config.toml`.
- `tix plugin schema`: print the embedded Draft 2020-12 manifest JSON Schema.

Validation and input errors exit with code `2`.
Input/output errors exit with code `1`.

## WebAssembly sharing

`crates/plugin-sdk` builds with `default = []` for `wasm32-unknown-unknown` with no operating system, filesystem, process, or network APIs.
`crates/dashboard-web` enables `tixology-plugin-sdk` under the `platform` Cargo feature.
The JSON envelope boundary enforces a 64 KiB (`65536` byte) limit on inputs and outputs and caps error diagnostics at 64 entries with a `diagnostics_truncated` warning.
