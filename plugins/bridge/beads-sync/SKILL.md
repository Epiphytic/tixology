# Beads Sync Bridge Plugin

Standardized skill for the `beads-sync` event bridge plugin (`plugins/bridge/beads-sync/`).

## Purpose

The `beads-sync` plugin reconciles an explicitly configured Tix project with a local Beads tracker using deterministic SHA-256 digest identities.
It implements `TixPlugin`, `BridgePlugin`, and `ConformanceHooks` in crate `tixology-ci-ops` with entrypoint `register_beads_sync_plugin`.
It supports `macos` and `linux` platforms.

Declared permissions:

- `filesystem = "workspace_write"`
- `network = "outbound"`
- `process_exec = true`
- `env_read = []`
- `secret_scopes = ["secret://bridges/beads-sync"]`

## Common usage

Run the commands below from the repository root to resolve, validate, and test the plugin:

```sh
tix plugin resolve --target beads-sync --no-overlay --json
tix plugin validate --plugins-dir plugins --no-overlay --json
tix ci bridge conformance
tix ci bridge beads-digest --domain tixology:mirror:beads:v1 --part https://tix.dev.epiphytic.org --part tixology --part task-id
```

Configure settings in `.tixology/config.toml` or a private `0600` host overlay (`~/.config/tixology/config.toml`):

```toml
[plugins.settings.beads-sync]
origin = "https://tix.dev.epiphytic.org"
project = "tixology"
scope = "/task/"
tracker = "/srv/team-tracker"
prefix = "bd"
interval_seconds = 60
import_sources = ["tracker"]
signer_ref = "secret://bridges/beads-sync/signer"
```

## Configuration keys

Configure this plugin under `[plugins.settings.beads-sync]`.
These settings are validated during configuration and plugin checks, but runtime `ingest` currently reads `config` from the event envelope payload.

- `origin` (optional string, 1 to 256 characters): Tix server origin URL.
- `project` (optional string, 1 to 128 characters): target Tix project identifier.
- `scope` (optional string, 1 to 256 characters): task tree scope prefix to reconcile.
- `tracker` (optional string, 1 to 512 characters): directory that contains the `.beads` subdirectory.
- `prefix` (optional string): issue ID prefix matching `^[a-zA-Z][a-zA-Z0-9_-]{0,31}$`.
- `interval_seconds` (optional integer, 1 to 86400): polling interval in seconds.
- `import_sources` (optional array of strings): enabled source names for reconciliation.
- `signer_ref` (required secret reference): default `secret://bridges/beads-sync/signer`.

Use `secret://bridges/beads-sync/...` secret references for signer credentials.
Do not store inline keys or tokens in configuration files.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that `signer_ref` resolves in the runtime secret store before starting reconciliation.
Confirm that `<tracker>/.beads` exists and uses safe permissions.
Run `tix ci bridge conformance` to confirm all eight SDK conformance scenarios pass.

## Troubleshooting

- `invalid_config`: verify the configured `tracker` directory is set and contains a `.beads` subdirectory.
- `invalid_input`: verify task IDs, vocab field arrays, and configuration values match schema rules.
- `missing_secret_ref`: bind `secret://bridges/beads-sync/signer` in the runtime secret store.
- `permission_denied`: confirm the host policy grants `workspace_write`, `outbound` network access, `process_exec`, and `secret://bridges/beads-sync`.
- `state_poisoned`: restart the bridge process after an unexpected internal panic.
- `invalid_manifest`: check `plugin.toml` against `schemas/plugin-manifest/v1/schema.json`.
