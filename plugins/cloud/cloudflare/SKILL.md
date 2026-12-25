# Cloudflare Provider Plugin

Standardized skill for the `cloudflare` cloud plugin (`plugins/cloud/cloudflare/`).

## Purpose

The `cloudflare` plugin integrates Cloudflare account placement, credential checks, discovery, write-budget analytics, and dashboard bundling with the unified Tixology plugin SDK.
It implements `TixPlugin`, `CloudPlugin`, and `ConformanceHooks` in crate `tixology-plugin-cloud-cloudflare` with entrypoint `register_plugin`.
It supports `macos` and `linux` platforms.

Declared permissions:

- `filesystem = "workspace_read"`
- `network = "outbound"`
- `process_exec = false`
- `env_read = []`
- `secret_scopes = ["secret://clouds/cloudflare"]`

## Common usage

Run the commands below from the repository root to resolve and validate the plugin:

```sh
tix plugin resolve --target cloudflare --no-overlay --json
tix plugin resolve --target cloudflare --profile <profile-name> --config path/to/config.toml --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
```

Configure defaults in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`):

```toml
[clouds.cloudflare]
enabled = true
account_ref = "secret://clouds/cloudflare/account"
worker_name = "tixology-dev"
```

## Configuration keys

Configure this plugin under `[clouds.cloudflare]` in `.tixology/config.toml` or `~/.config/tixology/config.toml`.

- `enabled` (required boolean): enables or disables the Cloudflare cloud plugin.
- `account_ref` (required secret reference): default `secret://clouds/cloudflare/account`.
- `worker_name` (optional string, 1 to 63 characters): lowercase DNS label matching `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`.
- `profiles` (optional object): named profile override tables for `account_ref` and `worker_name`.

Use `secret://clouds/cloudflare/...` secret references for all account identifiers and API tokens.
Do not store inline Cloudflare tokens in configuration files.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that `account_ref` falls within `secret://clouds/cloudflare` and resolves in the runtime secret store.
Confirm that any configured `worker_name` is a valid lowercase DNS label.
Confirm that the host policy grants `workspace_read` filesystem and `outbound` network permissions.

## Troubleshooting

- `invalid_cloudflare_enabled`: set `clouds.cloudflare.enabled` to a boolean (`true` or `false`).
- `invalid_secret_ref`: format `account_ref` as `secret://clouds/cloudflare/...`.
- `invalid_cloudflare_worker_name`: update `worker_name` to match `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`.
- `unknown_cloudflare_profile`: define the requested profile key under `[clouds.cloudflare.profiles.<name>]`.
- `missing_secret_ref`: bind the configured `secret://clouds/cloudflare/...` reference in the runtime secret store.
- `permission_denied`: confirm the host policy grants `workspace_read`, `outbound` network access, and `secret://clouds/cloudflare`.
