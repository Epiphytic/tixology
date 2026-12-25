# LocalVM Sandbox Plugin

Standardized skill for the `localvm` sandbox plugin (`plugins/sandbox/localvm/`).

## Purpose

The `localvm` plugin provides ephemeral local virtual machine isolation behind the unified Tixology plugin SDK.
It implements `TixPlugin`, `SandboxPlugin`, and `ConformanceHooks` in crate `tixology-plugin-sandbox-localvm` with entrypoint `register_plugin`.
It supports `macos` and `linux` platforms.
It wraps `tixology-agent-localvm` with revision pinning, image and profile matching, and orphan reconciliation.

Declared permissions:

- `filesystem = "workspace_write"`
- `network = "none"`
- `process_exec = true`
- `env_read = ["HOME", "PATH", "TMPDIR"]`
- `secret_scopes = ["secret://sandboxes/localvm"]`

## Common usage

Run the commands below from the repository root to resolve and validate the plugin:

```sh
tix plugin resolve --target localvm --no-overlay --json
tix plugin resolve --target localvm --profile <profile-name> --config path/to/config.toml --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
```

Configure defaults in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`):

```toml
[sandboxes.localvm]
profile = "default"
```

## Configuration keys

Configure this plugin under `[sandboxes.localvm]` in `.tixology/config.toml` or `~/.config/tixology/config.toml`.

- `profile` (required string): LocalVM profile identifier matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`.
- `profiles` (optional object): named profile override tables selecting an alternate `profile` value.

This plugin declares no secret key in `schema.json`, and unknown keys are rejected.
Do not add inline tokens, passwords, or `secret://` values in unknown keys.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that `[placement].allowed` contains `"localvm"` before resolving placement.
Confirm that the resolved `profile` identifier matches the schema pattern.
Confirm that the hypervisor backend is available and matches the approved revision, image digest, and profile.

## Troubleshooting

- `invalid_localvm_profile`: set `sandboxes.localvm.profile` to match `^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`.
- `unknown_localvm_profile`: define the requested profile key under `[sandboxes.localvm.profiles.<name>]`.
- `exec_outcome_unknown`: inspect guest state before retrying after a timed-out `exec` call.
- `permission_denied`: confirm the host policy grants `workspace_write`, `process_exec`, the required environment variables, and `secret://sandboxes/localvm`.
- `stale_revision`: run `preflight` again with the current configuration revision.
- `plugin_stopped`: do not reuse a stopped adapter instance after `shutdown`.
