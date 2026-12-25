# OpenAI Codex CLI Harness Plugin

Standardized skill for the `codex` coding harness plugin (`plugins/harness/codex/`).

## Purpose

The `codex` plugin integrates the OpenAI Codex CLI with the unified Tixology plugin SDK.
It implements `TixPlugin`, `HarnessPlugin`, and `ConformanceHooks` in crate `tixology-plugin-harness` with entrypoint `register_codex_plugin`.
It supports `macos` and `linux` platforms.
It enforces hook mappings from `schemas/harness-mappings/v1/codex.json` and `integrations/agent-turn/hooks/hooks.json`.
It manages the locked Codex release registry against immutable policy data in `schemas/plugins/codex-releases.v1.json`.

Declared permissions:

- `filesystem = "workspace_write"`
- `network = "none"`
- `process_exec = true`
- `env_read = ["HOME", "PATH", "USER", "TMPDIR", "CODEX_HOME"]`
- `secret_scopes = ["secret://plugins/codex"]`

## Common usage

Run the commands below from the repository root to resolve and validate the plugin:

```sh
tix plugin resolve --target codex --no-overlay --json
tix plugin resolve --target codex --preset builder-default --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
```

Configure defaults in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`):

```toml
[plugins.settings.codex]
executable = "codex"
model = "configured-default"
args = []
count = 1
orchestrator = "native-pool"
preset = "builder-default"
timeout_seconds = 60
```

## Configuration keys

Configure this plugin under `[plugins.settings.codex]`.
All keys are optional in `schema.json`.
The plugin defines no hardcoded runtime defaults.
The launcher omits the literal model value `configured-default` from argv.

- `executable` (optional string, 1 to 256 characters): path or name of the Codex CLI binary.
- `model` (optional string, 1 to 128 characters): model identifier passed to the CLI.
- `args` (optional array of strings): extra command-line arguments.
- `count` (optional integer, 1 to 64): maximum worker count for this harness.
- `orchestrator` (optional string): one of `native-pool`, `local`, `devcontainer`, `localvm`, `kubernetes`, or `gcp`.
- `preset` (optional string, 1 to 64 characters): named preset key defined under `[agents.presets.<name>]`.
- `timeout_seconds` (optional integer, 1 to 300): operation timeout in seconds.
- `release_pin` (optional string): pinned release formatted as `^[a-f0-9]{40}:[a-f0-9]{64}$`.

Use `secret://plugins/codex/...` secret references for any credential value.
Do not store inline tokens or passwords in configuration files.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that the Codex stdio JSON-RPC probe (`app-server --listen stdio://`) accepts the launch command shape.
Confirm that every required `agent-turn@tixology` hook is trusted and enabled when `repo_plugin_dir` is unset.
Verify that any `release_pin` matches the immutable entries in `schemas/plugins/codex-releases.v1.json`.

## Troubleshooting

- `invalid_codex_command`: pass a fresh local Codex `exec` command with a single bounded sandbox (`workspace-write` or `read-only`).
- `codex_release_error`: check the locked release registry state and verify the `release_pin` commit and digest.
- `preflight_required`: run `preflight` before calling `render_hook_config` or `launch_command`.
- `config_digest_mismatch`: run `preflight` again after any configuration value changes.
- `invalid_harness_model`: remove any leading `-` character from the `model` value.
- `launch_args_mismatch`: keep launch arguments equal to the arguments approved during preflight.
- `missing_secret_ref`: bind every required `secret://plugins/codex/...` reference in the secret store.
- `permission_denied`: confirm the host policy grants `workspace_write`, `process_exec`, `CODEX_HOME`, and `secret://plugins/codex`.
