# GitHub Events Bridge Plugin

Standardized skill for the `github-events` event bridge plugin (`plugins/bridge/github-events/`).

## Purpose

The `github-events` plugin admits authenticated GitHub pull request webhook deliveries, supersedes stale CI requests, and cancels stale attempts.
It implements `TixPlugin`, `BridgePlugin`, and `ConformanceHooks` in crate `tixology-ci-ops` with entrypoint `register_github_events_plugin`.
It supports `macos` and `linux` platforms.
It verifies HMAC-SHA256 signatures over `raw_body` before parsing JSON event fields.

Declared permissions:

- `filesystem = "workspace_write"`
- `network = "outbound"`
- `process_exec = true`
- `env_read = []`
- `secret_scopes = ["secret://bridges/github-events"]`

## Common usage

Run the commands below from the repository root to resolve, validate, and test the plugin:

```sh
tix plugin resolve --target github-events --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
tix ci bridge conformance
tix ci event snapshot --pin path/to/pin.json --plan path/to/plan.json
```

Configure settings in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`):

```toml
[plugins.settings.github-events]
repository = "Epiphytic/tixology"
origin = "https://tix.dev.epiphytic.org"
project = "tixology"
profile = "ci-default"
state_dir = ".tixology/bridge/github-events"
webhook_secret_ref = "secret://bridges/github-events/webhook"
github_token_ref = "secret://bridges/github-events/token"
```

## Configuration keys

Configure this plugin under `[plugins.settings.github-events]`.
These settings are validated during configuration and plugin checks only.
Runtime `ingest` reads webhook payloads and injected backend settings from the bridge envelope and runtime host.

- `repository` (optional string): GitHub repository matching `owner/repo`.
- `origin` (optional string, 1 to 256 characters): Tix server origin URL.
- `project` (optional string, 1 to 128 characters): target Tix project identifier.
- `profile` (optional string, 1 to 128 characters): CI listener profile name.
- `state_dir` (optional string, 1 to 512 characters): private directory path for bridge state.
- `webhook_secret_ref` (required secret reference): default `secret://bridges/github-events/webhook`.
- `github_token_ref` (optional secret reference): default `secret://bridges/github-events/token`.

Use `secret://bridges/github-events/...` secret references for all webhook secrets and API tokens.
Do not store inline GitHub tokens or webhook secrets in configuration files.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that `webhook_secret_ref` resolves in the runtime secret store before ingesting events.
Confirm that the GitHub API and Tix CI client backends are injected for mutating operations.
Run `tix ci bridge conformance` to confirm all eight SDK conformance scenarios pass.

## Troubleshooting

- `secret_required`: load the webhook secret from `webhook_secret_ref` before calling `ingest`.
- `missing_signature`: include the HMAC-SHA256 `signature` field in the webhook envelope.
- `missing_raw_body`: include the exact `raw_body` payload string for signature verification.
- `invalid_signature`: verify the webhook secret matches the sender signature for `raw_body`.
- `invalid_event_payload`: pass a JSON object containing `signature` and `raw_body`.
- `invalid_event_body`: ensure the authenticated `raw_body` parses as a valid JSON object.
- `missing_secret_ref`: bind `secret://bridges/github-events/webhook` in the runtime secret store.
- `permission_denied`: confirm the host policy grants `workspace_write`, `outbound` network access, `process_exec`, and `secret://bridges/github-events`.
