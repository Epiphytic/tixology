# OpenCode V2 Harness Plugin

Standardized skill for the `opencode` coding harness plugin (`plugins/harness/opencode/`).

## Purpose

The `opencode` plugin integrates OpenCode V2 loopback session control with the unified Tixology plugin SDK.
It implements `TixPlugin`, `HarnessPlugin`, and `ConformanceHooks` in crate `tixology-plugin-harness` with entrypoint `register_opencode_plugin`.
It supports `macos` and `linux` platforms.
It enforces hook mappings from `schemas/harness-mappings/v1/opencode.json`.
It communicates only with a password-protected HTTP/1.1 loopback server on `127.0.0.1`.

Declared permissions:

- `filesystem = "workspace_write"`
- `network = "loopback"`
- `process_exec = true`
- `env_read = ["HOME", "PATH", "USER", "TMPDIR", "TIXOLOGY_OPENCODE_URL"]`
- `secret_scopes = ["secret://plugins/opencode"]`

## Common usage

Run the commands below from the repository root to resolve and validate the plugin:

```sh
tix plugin resolve --target opencode --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
```

Configure defaults in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`):

```toml
[plugins.settings.opencode]
executable = "opencode"
model = "configured-default"
args = []
count = 1
orchestrator = "local"
timeout_seconds = 60
server_url = "http://127.0.0.1:4096"
server_password_ref = "secret://plugins/opencode/server-password"
```

## Configuration keys

Configure this plugin under `[plugins.settings.opencode]`.
All keys are optional in `schema.json`.
The plugin defines no hardcoded runtime defaults.
The launcher omits the literal model value `configured-default` from argv.

- `executable` (optional string, 1 to 256 characters): path or name of the OpenCode CLI binary.
- `model` (optional string, 1 to 128 characters): model identifier passed to the CLI.
- `args` (optional array of strings): extra command-line arguments.
- `count` (optional integer, 1 to 64): maximum worker count for this harness.
- `orchestrator` (optional string): one of `native-pool`, `local`, `devcontainer`, `localvm`, `kubernetes`, or `gcp`.
- `preset` (optional string, 1 to 64 characters): named preset key defined under `[agents.presets.<name>]`.
- `timeout_seconds` (optional integer, 1 to 300): operation timeout in seconds.
- `server_url` (optional string): loopback URL matching `^http://127\.0\.0\.1:[0-9]{1,5}/?$`.
- `server_password_ref` (optional secret reference): default `secret://plugins/opencode/server-password`, matching `^secret://plugins/opencode/[A-Za-z0-9._/-]+$`.

Use `secret://plugins/opencode/...` secret references for any credential value.
Do not store inline passwords or tokens in configuration files.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that `server_url` uses `http://127.0.0.1:<port>` with no userinfo, query string, fragment, or extra path segment.
Confirm that `server_password_ref` resolves in the runtime secret store whenever `server_url` is set (the manifest `default_ref` applies when the key is omitted).
Verify that `render_hook_config` and `launch_command` reuse the exact revision and configuration digest approved during preflight.

## Troubleshooting

- `invalid_server_url`: set `server_url` to `http://127.0.0.1:<port>` with a nonzero port and no extra URL components.
- `missing_secret_ref`: bind `secret://plugins/opencode/server-password` (or the configured reference) in the runtime secret store.
- `opencode_recovery_hold`: inspect the active loopback session before sending another turn.
- `opencode_unconfirmed_exit`: verify the session process exited before starting a replacement run.
- `preflight_required`: run `preflight` before calling `render_hook_config` or `launch_command`.
- `config_digest_mismatch`: run `preflight` again after any configuration value changes.
- `permission_denied`: confirm the host policy grants `workspace_write`, `loopback` network, `process_exec`, and `secret://plugins/opencode`.
