# Google Cloud Provider Plugin

Standardized skill for the `gcp` cloud plugin (`plugins/cloud/gcp/`).

## Purpose

The `gcp` plugin integrates Google Compute Engine placement, secret-reference readiness checks, and managed VM provisioning with the unified Tixology plugin SDK.
It implements `TixPlugin`, `CloudPlugin`, and `ConformanceHooks` in crate `tixology-plugin-cloud-gcp` with entrypoint `register_plugin`.
It supports `macos` and `linux` platforms.
It wraps `tixology-agent-cloud` behind central configuration and preflight guards.

Declared permissions:

- `filesystem = "none"`
- `network = "outbound"`
- `process_exec = false`
- `env_read = []`
- `secret_scopes = ["secret://clouds/gcp"]`

## Common usage

Run the commands below from the repository root to resolve and validate the plugin:

```sh
tix plugin resolve --target gcp --config path/to/config.toml --no-overlay --json
tix plugin resolve --target gcp --profile <profile-name> --config path/to/config.toml --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
```

The repository default `.tixology/config.toml` sets `enabled = false` and `project_id = "placeholder-project"`.
Override these values in a real configuration file or private `0600` host overlay before enabling GCP placement:

```toml
[clouds.gcp]
enabled = true
project_id = "my-gcp-project"
region = "us-central1"
zone = "us-central1-a"
connection = "tix-builders"
secret_ref = "secret://clouds/gcp/default"
```

## Configuration keys

Configure this plugin under `[clouds.gcp]` in `.tixology/config.toml` or `~/.config/tixology/config.toml`.

- `enabled` (required boolean): enables or disables the GCP cloud plugin.
- `project_id` (required string, 1 to 64 characters): GCP project identifier. Do not keep `placeholder-project` when `enabled` is `true`.
- `region` (required string, 1 to 64 characters): target Google Cloud region.
- `secret_ref` (required secret reference): default `secret://clouds/gcp/default`.
- `zone` (optional string, 1 to 64 characters): target compute zone inside `region`.
- `connection` (optional string): connection name matching `^tix-[a-z0-9-]{1,58}[a-z0-9]$`.
- `profiles` (optional object): named profile override tables for `project_id`, `region`, `zone`, `connection`, and `secret_ref`.

Use `secret://clouds/gcp/...` secret references for all credentials.
Do not store inline service-account keys or access tokens in configuration files.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that `[placement].allowed` contains `"gcp"` before resolving GCP placement.
Confirm that `project_id` is not `placeholder-project` when `enabled` is `true`.
Confirm that `secret_ref` resolves inside `secret://clouds/gcp` and exists in the runtime secret store.

## Troubleshooting

- `placeholder_config_value`: replace `placeholder-project` with a real GCP project ID before running `tix plugin resolve --target gcp`.
- `placeholder_gcp_project_id`: set a real `project_id` when `clouds.gcp.enabled` is `true`.
- `invalid_gcp_project_id`: set `project_id` to a non-empty string up to 64 characters.
- `invalid_gcp_region`: set `region` to a non-empty string up to 64 characters.
- `unknown_gcp_profile`: define the requested profile key under `[clouds.gcp.profiles.<name>]`.
- `missing_secret_ref`: bind the configured `secret://clouds/gcp/...` reference in the runtime secret store.
- `permission_denied`: confirm the host policy grants `outbound` network access and `secret://clouds/gcp`.
