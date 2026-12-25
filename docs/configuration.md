# Central configuration and external schemas

This document describes the central configuration format, precedence rules, external schemas, and WebAssembly sharing contract for Tixology.

## Configuration files

Tixology uses two TOML configuration files:

- Repository defaults: `.tixology/config.toml` (versioned in Git, no secrets).
- Host overlay: `~/.config/tixology/config.toml` (machine-local overrides, private file mode `0600` or stricter).

Tixology refuses to read a host overlay that is a symbolic link, belongs to another user, or grants group or world permissions.

Set `XDG_CONFIG_HOME` to override `~/.config`.
The CLI reads `$XDG_CONFIG_HOME/tixology/config.toml` when `XDG_CONFIG_HOME` is non-empty.

## Precedence order

Tixology merges configuration values from lowest to highest precedence:

1. External schema defaults (`crates/config-core` defaults matching `schemas/central-config/v1/schema.json`).
2. Repository defaults (`.tixology/config.toml`).
3. Host overlay (`~/.config/tixology/config.toml`).
4. Explicit CLI flags.

Every leaf key records its winning source in the `sources` map returned by `tix config show --json`.

## Secret reference rules

Do not put tokens, API keys, or private keys in `.tixology/config.toml` or `~/.config/tixology/config.toml`.
Use a `secret://` reference for every `*_ref` field (`secret_ref`, `account_ref`, `signer_ref`, and any `*_ref` key under `[plugins.settings.*]`).
The validator requires every `*_ref` value (including array elements) to match `^secret://[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`, and rejects objects or primitive non-string values under `*_ref` keys.
The validator also rejects:

- Inline secret token prefixes matched at non-alphanumeric token boundaries (`-----BEGIN `, `sk-`, `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`, `npm_`, `AIza`, `nsec1`, `AKIA`, `ASIA`, `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`, `glpat-`, and `Bearer `).
- URL userinfo credentials (`scheme://user:pass@host`) in string values.
- Literal non-`secret://` values under sensitive keys (`password`, `passwd`, `pwd`, `passphrase`, `token`, `secret`, `api_key`, `apikey`, `private_key`, `authorization`) and sensitive CLI flags (such as `--password=value` or `--password value`).

Valid `secret://` references skip token-prefix scanning.
Diagnostic messages never echo rejected secret values, offending TOML source lines, or raw deserialization inputs.

## External versioned schemas

Versioned JSON Schema Draft 2020-12 files live under `schemas/`:

- `schemas/central-config/v1/schema.json`: validates the effective merged central configuration. Partial repository configs (which must include `schema_version`) and partial host overlays are merged with schema defaults before validation.
- `schemas/harness-mappings/v1/schema.json`: validates per-harness event and tool mapping files (`agy.json`, `claude.json`, `codex.json`, `opencode.json`).
- `schemas/profiles/v1/schema.json`: validates runtime profile tables (`runtime-profiles.json`).

`crates/config-core` validates all external files at runtime and rejects unknown fields, duplicate JSON keys, and excessive nesting depth.

## Code search compatibility

`.tixology/code-search.json` remains supported.
If `[search]` is not set in `.tixology/config.toml` or the host overlay, the native loader reads `.tixology/code-search.json` into `search` with source `repo_config`.

## CLI commands

Run the commands below from a repository checkout:

- `tix config validate --no-overlay --json`: validate `.tixology/config.toml` and external schemas.
- `tix config show --no-overlay --json`: display the effective configuration, SHA-256 digest, secret references, placement summary, and provenance map.
- `tix config schema --kind central-config`: print an embedded JSON Schema (`central-config`, `harness-mapping`, or `runtime-profiles`).
- `tix config mappings --json`: validate and list external harness mappings.
- `tix config check-placement --policy-json '...' --claim-json '...' --now 100 --active 0 --json`: run fail-closed local placement admission.

Validation and input errors exit with code `2`.
Input/output errors exit with code `1`.

## WebAssembly sharing

`crates/config-core` compiles with `default = []` for `wasm32-unknown-unknown` without operating system, filesystem, process, or network APIs.
`crates/dashboard-web` enables `crates/config-core` through the `platform` Cargo feature.
The JSON envelope boundary enforces a 64 KiB (`65536` byte) limit on both input and output payloads.
Error envelopes cap diagnostic lists at 64 entries (appending a `diagnostics_truncated` warning when entries are omitted) and shrink further if needed so serialized error output stays valid JSON within 64 KiB.
Both `crates/cli` and `crates/dashboard-web` return identical JSON envelopes and diagnostic codes for the same inputs.
