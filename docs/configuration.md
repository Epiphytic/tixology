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
Use a `secret://` reference for every `*_ref` field (`secret_ref`, `account_ref`, `signer_ref`).
The validator rejects any `*_ref` field that does not match `^secret://[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$`.
The validator also rejects inline secret markers (such as `-----BEGIN `, `sk-`, `ghp_`, `github_pat_`, `AIza`, `nsec1`, and `Bearer `) in string fields and argument lists.

## External versioned schemas

Versioned JSON Schema Draft 2020-12 files live under `schemas/`:

- `schemas/central-config/v1/schema.json`: validates central configuration files.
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
Both `crates/cli` and `crates/dashboard-web` return identical JSON envelopes and diagnostic codes for the same inputs.
