# DevContainer / Podman Sandbox Plugin

Standardized skill for the `devcontainer` sandbox plugin (`plugins/sandbox/devcontainer/`).

## Purpose

The `devcontainer` plugin provides isolated Podman container execution, worker receipts, subscription placement, and CI prebuild profiles behind the unified Tixology plugin SDK.
It implements `TixPlugin`, `SandboxPlugin`, and `ConformanceHooks` in crate `tixology-plugin-sandbox-devcontainer` with entrypoint `register_plugin`.
It supports `macos` and `linux` platforms.

Declared permissions:

- `filesystem = "workspace_write"`
- `network = "loopback"`
- `process_exec = true`
- `env_read = ["HOME", "PATH", "CONTAINER_CONNECTION", "XDG_RUNTIME_DIR", "TMPDIR"]`
- `secret_scopes = ["secret://sandboxes/devcontainer"]`

## Common usage

Run the commands below from the repository root to resolve and validate the plugin:

```sh
tix plugin resolve --target devcontainer --config path/to/config.toml --no-overlay --json
tix plugin resolve --target devcontainer --profile <profile-name> --config path/to/config.toml --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
```

The repository default `.tixology/config.toml` sets `image_digest = "sha256:placeholder"`.
Replace that placeholder with a real 64-hex SHA-256 image digest before resolving or starting a container:

```toml
[sandboxes.devcontainer]
image_digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
network = "none"
memory = "4g"
cpus = 3
pids_limit = 512
```

## Configuration keys

Configure this plugin under `[sandboxes.devcontainer]` in `.tixology/config.toml` or `~/.config/tixology/config.toml`.
The plugin defines no hardcoded resource limits.

- `image_digest` (required string): container image digest matching `^sha256:(?:placeholder|[a-f0-9]{64})$`.
- `network` (optional string): allowlisted network mode (`none`, `slirp4netns`, `pasta`, `bridge`, or `bridge:<name>`). The manifest declares `loopback`, which allows only `none`; `slirp4netns`, `pasta`, and `bridge` modes require an `outbound` network grant.
- `memory` (optional in schema, required positive size in preflight): memory limit string (1 to 32 characters), such as `"4g"`.
- `cpus` (optional in schema, required positive number in preflight): CPU limit from `0.01` to `128`.
- `pids_limit` (optional in schema, required positive integer in preflight): process limit from `1` to `65536`.
- `profiles` (optional object): named profile override tables.

This plugin declares no secret key in `schema.json`, and unknown keys are rejected.
Do not add inline tokens, passwords, or `secret://` values in unknown keys.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that `image_digest` pins a real 64-hex SHA-256 digest and not `sha256:placeholder`.
Confirm that `memory`, `cpus`, and `pids_limit` are present and positive.
Confirm that `network` matches the granted network permission ceiling and that Podman is reachable before `prepare`.

## Troubleshooting

- `placeholder_config_value`: replace `sha256:placeholder` with a real 64-hex `sha256:` image digest.
- `missing_resource_limit`: set positive values for `memory`, `cpus`, and `pids_limit` in `[sandboxes.devcontainer]` or the selected profile.
- `exec_outcome_unknown`: inspect container state before retrying after a timed-out `exec` call.
- `network_permission_exceeded`: grant `outbound` network permission before using `slirp4netns`, `pasta`, or `bridge` modes, or set `network = "none"`.
- `permission_denied`: confirm the host policy grants `workspace_write`, `loopback` network, `process_exec`, and the required environment variables.
- `invalid_manifest`: check `plugin.toml` against `schemas/plugin-manifest/v1/schema.json`.
- `stale_revision`: run `preflight` again with the current configuration revision.
