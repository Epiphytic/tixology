# Claude Code Harness Plugin

Standardized skill for the `claude` coding harness plugin (`plugins/harness/claude/`).

## Purpose

The `claude` plugin integrates Claude Code with the unified Tixology plugin SDK.
It implements `TixPlugin`, `HarnessPlugin`, and `ConformanceHooks` in crate `tixology-plugin-harness` with entrypoint `register_claude_plugin`.
It supports `macos` and `linux` platforms.
It enforces hook mappings from `schemas/harness-mappings/v1/claude.json` and `integrations/agent-turn/hooks/hooks.json`.
On hook denial or error, Claude Code fails closed with exit code `2` and a stderr message.

Declared permissions:

- `filesystem = "workspace_write"`
- `network = "none"`
- `process_exec = true`
- `env_read = ["HOME", "PATH", "USER", "TMPDIR"]`
- `secret_scopes = ["secret://plugins/claude"]`

## Common usage

Run the commands below from the repository root to resolve and validate the plugin:

```sh
tix plugin resolve --target claude --no-overlay --json
tix plugin resolve --target claude --preset reviewer-claude-auto --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
```

Configure defaults in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`):

```toml
[plugins.settings.claude]
executable = "claude"
model = "opus"
args = ["--permission-mode", "auto"]
count = 1
orchestrator = "local"
preset = "reviewer-claude-auto"
timeout_seconds = 60
```

## Configuration keys

Configure this plugin under `[plugins.settings.claude]`.
All keys are optional in `schema.json`.
The plugin defines no hardcoded runtime defaults.
The launcher omits the literal model value `configured-default` from argv.

- `executable` (optional string, 1 to 256 characters): path or name of the Claude Code binary.
- `model` (optional string, 1 to 128 characters): model identifier passed to the CLI.
- `args` (optional array of strings): extra command-line arguments.
- `count` (optional integer, 1 to 64): maximum worker count for this harness.
- `orchestrator` (optional string): one of `native-pool`, `local`, `devcontainer`, `localvm`, `kubernetes`, or `gcp`.
- `preset` (optional string, 1 to 64 characters): named preset key defined under `[agents.presets.<name>]`.
- `timeout_seconds` (optional integer, 1 to 300): operation timeout in seconds.

Use `secret://plugins/claude/...` secret references for any credential value.
Do not store inline tokens or passwords in configuration files.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that the Claude authentication status probe succeeds before dispatch.
Confirm rendered hooks include the 45-second `Stop` hook timeout and separated `SessionStart` matchers (`startup|resume` and `startup|compact|clear`).
Verify that `render_hook_config` and `launch_command` reuse the exact revision and configuration digest approved during preflight.

## Troubleshooting

- `preflight_required`: run `preflight` before calling `render_hook_config` or `launch_command`.
- `config_digest_mismatch`: run `preflight` again after any configuration value changes.
- `invalid_harness_model`: remove any leading `-` character from the `model` value.
- `launch_args_mismatch`: keep launch arguments equal to the arguments approved during preflight.
- `launch_model_mismatch`: remove conflicting `--model` flags between `args` and the launch specification.
- `missing_secret_ref`: bind every required `secret://plugins/claude/...` reference in the secret store.
- `permission_denied`: confirm the host policy grants `workspace_write`, `process_exec`, the required environment variables, and `secret://plugins/claude`.
- `shutdown_incomplete`: inspect leaked launch handles when cleanup returns an error during `shutdown`.
