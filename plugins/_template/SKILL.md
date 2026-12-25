# Example Plugin

Copy `plugins/_template/` to `plugins/<kind>/<id>/` to create a new Tixology plugin.
Update `plugin.toml`, `schema.json`, `SKILL.md`, `mappings/`, and `conformance/scenarios.json`.

## Purpose

Describe what this plugin does and which plugin kind it implements (`harness`, `cloud`, `sandbox`, or `bridge`).
Record the crate name, entrypoint symbol, and supported platforms (`macos`, `linux`, `windows`, or `wasm32`).

## Common usage

Run `tix plugin check-template --json` to validate the template directory.
Run `tix plugin list --json` to verify discovery of the copied plugin directory.
Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to check the manifest and configuration schema.

```toml
[plugins.settings.example-plugin]
mode = "local"
timeout_seconds = 30
api_key_ref = "secret://plugins/example-plugin/api-key"
```

## Configuration keys

Configure this plugin under `[plugins.settings.<id>]` in `.tixology/config.toml` or `~/.config/tixology/config.toml`.

- `mode` (required): operating mode string (1 to 64 characters).
- `timeout_seconds` (optional): operation timeout in seconds (1 to 300).
- `api_key_ref` (optional): secret reference formatted as `secret://plugins/example-plugin/...`. Do not store inline tokens.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --no-overlay --json` to verify the manifest, configuration schema, and permission ceiling.
Confirm that every declared secret reference resolves in the runtime secret store before dispatch.
Run the eight-scenario conformance harness for the plugin kind before deployment.

## Troubleshooting

- `invalid_manifest`: check `plugin.toml` against `schemas/plugin-manifest/v1/schema.json`.
- `permission_denied`: confirm the host policy grants every declared filesystem, network, process, environment, and secret scope permission.
- `missing_secret_ref`: bind the required `secret://...` reference in the secret store or host overlay.
- `stale_revision`: run the preflight check again with the current configuration revision.
