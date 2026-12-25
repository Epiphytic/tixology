# Example Plugin

Copy `plugins/_template/` to `plugins/<kind>/<id>/` to create a new Tixology plugin.
Update `plugin.toml`, `schema.json`, `mappings/`, and `conformance/scenarios.json`.

## Purpose

Describe what this plugin does and which Tixology plugin kind it implements (`harness`, `cloud`, `sandbox`, or `bridge`).

## Configuration keys

Configure this plugin under `[plugins.settings.<id>]` in `.tixology/config.toml` or `~/.config/tixology/config.toml`.

- `mode` (required): operating mode string.
- `timeout_seconds` (optional): operation timeout in seconds (1 to 300).
- `api_key_ref` (optional): secret reference formatted as `secret://...`. Do not store inline tokens.

## Preflight checks

Run `tix plugin validate --plugins-dir plugins --json` to verify the manifest and configuration bindings.
Confirm that every declared `secret_ref` resolves in the runtime secret store before dispatch.

## Troubleshooting

- `invalid_manifest`: check `plugin.toml` against `schemas/plugin-manifest/v1/schema.json`.
- `permission_denied`: confirm the host policy grants every declared filesystem, network, process, environment, and secret scope permission.
- `missing_secret_ref`: bind the required `secret://...` reference in the configuration overlay.
