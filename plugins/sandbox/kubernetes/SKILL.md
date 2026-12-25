# Kubernetes Sandbox Plugin

Standardized skill for the `kubernetes` sandbox plugin (`plugins/sandbox/kubernetes/`).

## Purpose

The `kubernetes` plugin provides Kubernetes worker pod execution and broker custody behind the unified Tixology plugin SDK.
It implements `TixPlugin`, `SandboxPlugin`, and `ConformanceHooks` in crate `tixology-plugin-sandbox-kubernetes` with entrypoint `register_plugin`.
It supports `macos` and `linux` platforms.
It wraps `tixology-agent-kubernetes` with namespace and image pinning, scope revocation before deletion, and observe-based reconciliation.

Declared permissions:

- `filesystem = "workspace_read"`
- `network = "outbound"`
- `process_exec = false`
- `env_read = []`
- `secret_scopes = ["secret://sandboxes/kubernetes"]`

## Common usage

Run the commands below from the repository root to resolve and validate the plugin:

```sh
tix plugin resolve --target kubernetes --no-overlay --json
tix plugin resolve --target kubernetes --profile <profile-name> --config path/to/config.toml --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
```

Configure defaults in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`):

```toml
[sandboxes.kubernetes]
namespace = "tix-workers"
context = "default"
```

## Configuration keys

Configure this plugin under `[sandboxes.kubernetes]` in `.tixology/config.toml` or `~/.config/tixology/config.toml`.

- `namespace` (required string): RFC 1123 DNS label matching `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`.
- `context` (optional string, 1 to 128 characters): Kubernetes client context name.
- `profiles` (optional object): named profile override tables for `namespace` and `context`.

Use `secret://sandboxes/kubernetes/...` secret references for any credential value.
Do not store inline kubeconfig tokens or certificates in configuration files.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that `[placement].allowed` contains `"kubernetes"` before resolving placement.
Confirm that `namespace` is a valid RFC 1123 DNS label.
Confirm that the host policy grants `workspace_read` filesystem and `outbound` network access.

## Troubleshooting

- `invalid_kubernetes_namespace`: set `namespace` to a valid lowercase RFC 1123 DNS label.
- `invalid_kubernetes_context`: set `context` to a non-empty string up to 128 characters.
- `unknown_kubernetes_profile`: define the requested profile key under `[sandboxes.kubernetes.profiles.<name>]`.
- `exec_outcome_unknown`: inspect pod state before retrying after a timed-out `exec` call.
- `permission_denied`: confirm the host policy grants `workspace_read`, `outbound` network access, and `secret://sandboxes/kubernetes`.
- `stale_revision`: run `preflight` again with the current configuration revision.
