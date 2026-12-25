# Queue Watcher Bridge Plugin

Standardized skill for the `queue-watcher` event bridge plugin (`plugins/bridge/queue-watcher/`).

## Purpose

The `queue-watcher` plugin observes ready queue stalls with private `0600` state persistence and bounded local model advisory explanations.
It implements `TixPlugin`, `BridgePlugin`, and `ConformanceHooks` in crate `tixology-ci-ops` with entrypoint `register_queue_watcher_plugin`.
It supports `macos` and `linux` platforms.

Declared permissions:

- `filesystem = "workspace_write"`
- `network = "loopback"`
- `process_exec = true`
- `env_read = []`
- `secret_scopes = ["secret://bridges/queue-watcher"]`

## Common usage

Run the commands below from the repository root to resolve, validate, and test the plugin:

```sh
tix plugin resolve --target queue-watcher --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
tix ci bridge conformance
tix ci bridge queue-watcher-poll --state path/to/state.json --rows path/to/rows.json
```

Configure settings in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`):

```toml
[plugins.settings.queue-watcher]
state_path = ".tixology/bridge/queue-watcher/state.json"
model = "local"
port = 11434
seconds = 1800
observations = 3
max_gap = 660
signer_ref = "secret://bridges/queue-watcher/signer"
```

## Configuration keys

Configure this plugin under `[plugins.settings.queue-watcher]`.
These settings are validated during configuration and plugin checks only.
Runtime `ingest` reads `rules` and `state_path` from the event envelope payload, and `tix ci bridge queue-watcher-poll` reads CLI flags with built-in defaults (`1800`, `3`, and `660`).
The `model` and `port` keys are not wired to a local model caller yet (`query_local_model` has no caller).

- `state_path` (optional string, 1 to 512 characters): private `0600` state file path.
- `model` (optional string, 1 to 128 characters): local advisory model identifier.
- `port` (optional integer, 1 to 65535): loopback port for the local advisory model server.
- `seconds` (optional integer, 1 to 604800): minimum stall duration in seconds.
- `observations` (optional integer, 2 to 1000): minimum number of observations before alerting.
- `max_gap` (optional integer, 1 to 86400): maximum gap in seconds between consecutive polls.
- `signer_ref` (required secret reference): default `secret://bridges/queue-watcher/signer`.

Use `secret://bridges/queue-watcher/...` secret references for signer credentials.
Do not store inline keys or tokens in configuration files.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that `signer_ref` resolves in the runtime secret store before polling.
Confirm that `seconds` and `max_gap` are positive and `observations` is at least `2`.
Confirm that `state_path` uses mode `0600` and is not locked by another watcher process.
Run `tix ci bridge conformance` to confirm all eight SDK conformance scenarios pass.

## Troubleshooting

- `invalid_input`: set positive `seconds` and `max_gap` values and set `observations` to `2` or greater.
- `missing_secret_ref`: bind `secret://bridges/queue-watcher/signer` in the runtime secret store.
- `permission_denied`: confirm the host policy grants `workspace_write`, `loopback` network, `process_exec`, and `secret://bridges/queue-watcher`.
- `state_poisoned`: restart the bridge process after an unexpected internal panic.
- `invalid_manifest`: check `plugin.toml` against `schemas/plugin-manifest/v1/schema.json`.
