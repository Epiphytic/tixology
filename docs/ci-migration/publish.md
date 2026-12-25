# Release publication with native Tix provenance (MCI-09)

GitHub Actions remains authoritative until MCI-12 cutover. This conversion
maps `.github/workflows/release.yml` to Tix CI publication tooling, native
provenance verification, and installer trust updates. Nothing here modifies
live `.github/workflows/*.yml`, `.github/actions/*`, or
`.github/scripts/publish.sh`, and nothing enables production publication in
shadow mode.

## Scope and privilege separation

The release pipeline separates build execution, private evidence retention,
public statement export, and GitHub Release publication:

1. **Offline review-only checks (`tix ci migration publish-profile`)**:
   Locked container profiles run `release-select-offline` (`j7r0`) and
   `release-publish-offline` (`j10r0`) in the digest-pinned `tixology-ci`
   AMD64 image with `network: none` and no credentials.
2. **Release builds (`release/build`, rows `j9r0` to `j9r3`)**: Four CLI
   targets (`aarch64-apple-darwin`, `aarch64-unknown-linux-gnu`,
   `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`) remain explicitly in
   `missing` until prebuilt Ubuntu 22.04 Rust images, native macOS runners,
   and full workspace input snapshots exist. The 19 transitive `phase-checks`
   rows remain delegated to MCI-07.
3. **Private Tix evidence archive (`.github/scripts/tix_release_publish.py`)**:
   The `archive-evidence` subcommand verifies every required Tix CI receipt
   with `tix ci verify --trust`, checks `tix ci inspect`, confirms complete
   archived logs, matches `ASSET_DIGEST` records against all five build assets,
   and atomically writes private `archive/original` (mode `0600`) before any
   public export.
4. **Public statement export (`tix ci release export-statement` / `verify-statement`)**:
   The native Rust CLI (`crates/ci-ops/src/release_statement.rs`, replacing the
   retired `.devcontainer/tix-ci/release/statement.py`) exports `statement.json`
   using an explicit `--repository` binding and immediately verifies it as an
   independent consumer without archive or key access. If public export is
   withheld or fails, `archive/original` stays intact and no GitHub write
   occurs. The deterministic plugin bundle is produced by
   `tix ci release bundle-plugin` (`crates/ci-ops/src/release_bundle.rs`);
   `.github/scripts/bundle_codex_release.py` is retained only as a deprecated
   1-release compatibility shim for legacy local auto-updaters.
   When invoking `.github/scripts/tix_release_publish.py`, callers must supply
   an explicit absolute `TIX_BIN` path under trusted parent directories.
5. **Immutable publication (`publish`)**: The publisher enforces shadow target
   isolation (refusing `Epiphytic/tixology` and repository ID `1481722192` in
   shadow mode), verifies `statement.json` offline before calling GitHub,
   locks the private `0700` state directory, creates an SSH-signed annotated
   Git tag (appending the armored signature to `POST git/tags` `message` since
   `verification` is response-only, and verifying the returned tag object
   before `POST git/refs`), writes fsynced atomic reservation markers whose
   existence stops duplicate tag/draft/publish writes under stale listings,
   creates a draft release with `tixology-release-intent-v1` over all six
   published assets (four binaries, `tix-agent-turn.zip`, and `statement.json`),
   uploads only missing assets on retry, rejects conflicting bytes, publishers,
   or non-`uploaded` asset states, and verifies the published release after
   transition. Note: if an upload is interrupted and GitHub leaves the draft
   asset in a non-`uploaded` state (such as `starter`), retries refuse it
   until an operator deletes that incomplete asset before retrying.
6. **Independent verification (`verify-release`)**: Public consumers verify the
   signed annotated tag, publisher identity, all six asset digests, and
   `statement.json` using only public GitHub reads and public trust pins.
   Asset downloads accept `200` or `302` and follow at most one HTTPS redirect
   (or loopback HTTP redirect when the API base is loopback HTTP) without
   forwarding `Authorization`. Operators can optionally pass `--tix-archive` to
   cross-check the public release against `archive/original` and `<tag>.audit`.

## Native provenance layers

Each published release binds the exact repository, tag, commit, and asset
SHA-256 digests across three independent layers:

| Layer | Format and signer | Visibility |
| --- | --- | --- |
| Tix CI build receipts | DSSE envelopes verified via `tix ci verify --trust` plus `ASSET_DIGEST` log lines | Private (`archive/original`) |
| Public release statement | Canonical `tix-release-approval-v1` `statement.json` signed with Ed25519 organization release key | Public release asset |
| Release Git tag | Annotated Git tag signed with SSH (`ssh-keygen -Y sign -n git`) | Public Git ref |

The optional post-publication Apple attachment (`tix-macos-developer-id.zip`,
uploader ID `62965078`) remains permitted on already-published release retries
while preserving all original asset checks.

## GitHub-native attestation signing bridge analysis

GitHub Actions `actions/attest` mints Sigstore certificates from GitHub's OIDC
issuer (`https://token.actions.githubusercontent.com`). Native Tix CI listeners
cannot mint GitHub Actions OIDC tokens for builds that run outside GitHub
Actions.

- **Recommended cutover model (no runtime bridge)**: Update `setup.sh` trust
  policy before MCI-12 so native releases (`>= native_tix.min_version`) verify
  SSH-signed annotated tags and `statement.json` directly against pinned
  organization keys, while historical releases (`<= github_actions.max_version`)
  continue to verify through `gh attestation verify`.
- **Exception path (minimal read-only bridge)**: If an external consumer policy
  still requires a GitHub-native attestation before that consumer migrates,
  document a time-limited exception before MCI-12 cutover. Limit the bridge to
  verifying the published `statement.json`, SSH tag signature, and immutable
  asset digests before issuing any wrapper attestation. Never grant build
  guests GitHub OIDC or publication tokens.

## Installer trust policy and recovery (`setup.sh`)

When `TIX_TRUST_POLICY_FILE` is unset, `setup.sh` keeps the existing default
GitHub Actions verification path with zero extra `gh` calls.

When `TIX_TRUST_POLICY_FILE` is set, `setup.sh` requires an absolute path to a
regular single-link file (no symlinks), owned by UID 0 or the current user,
with mode disbarring group and world writes, under trusted parent directories.
The policy JSON (`format: 1`) defines:

- `repository`, `host`, and `source_ref`.
- `github_actions`: `enabled`, `workflow`, `oidc_issuer`, `runner_environment`,
  and optional `max_version`.
- `native_tix`: `enabled`, optional `min_version`, and `keys` (each with `id`,
  64-hex `pubkey_hex`, `min_version`, `max_version`, and `revoked`).
- Optional `tag_verification`: `required`, `principal`, and `allowed_signers`.

For releases where `native_tix` applies, `setup.sh` never falls back to GitHub
Actions. It verifies the SSH-signed annotated tag (when required), downloads
`statement.json`, checks canonical JSON encoding, repository, tag, commit, and
asset SHA-256, and verifies the Ed25519 signature using Python `cryptography`
or OpenSSL 3+ (`pkeyutl -verify -rawin`). Setting `TIX_NATIVE_VERIFY_BACKEND`
to `cryptography` or `openssl` selects a specific backend for qualification.
On macOS, `/usr/bin/openssl` is LibreSSL 3.3.6 and lacks `-rawin` Ed25519; use
Python `cryptography` or OpenSSL 3+ on `PATH`. The inline statement verifier
uses chunked SHA-256 hashing for Python 3.9+ compatibility (including macOS
`/usr/bin/python3`).

For key rotation, add the new key with its `min_version`, publish with the new
key, and keep the old key bounded by `max_version` if older tags stay valid.
For compromise recovery, set `revoked: true` on the compromised key; `setup.sh`
immediately rejects releases signed only by that key and keeps existing
installed binaries intact.

## Disposable repository rehearsal

Use a disposable repository identity (for example
`disposable-org/tixology-rehearsal`) and isolated loopback HTTP endpoints for
rehearsals. Never pass production credentials or target `Epiphytic/tixology`
in shadow mode.

Run offline checks and converter verification from the repository root
(requires a built `tix` via `TIXOLOGY_TEST_TIX_BIN` or `CARGO_TARGET_DIR`; see [README.md](README.md#ci-migration-source-contract-mci-01)):

~~~sh
python3 -B -m unittest discover -s .devcontainer/tix-ci/release -v
uv run --no-project --with pyyaml==6.0.3 --with cryptography==46.0.7 python3 -B -m unittest discover -s docs/ci-migration -p 'test_publish_migration.py' -v
tix ci migration publish-profile verify-conversion
bash qa/installer.sh
~~~

On base revision `ecf0cb365a328e5d16ca169daf2f3f4fbde2a9a3`,
`tix ci migration publish-profile verify-conversion` reports:

- Source digest: `26d39c383fb0820317fddb1bf061c8f77072163ef6d09f3850341174b2d0ced7`
- Candidate digest: `bf080407ba94b0db69b27661b0bf3496e7a8933463a6519cc794afe2a1645047`
- Rendered rows: `j7r0` (`release/select`), `j10r0` (`release/publish`)
- Active: `false`

Run the dual-host end-to-end qualification on SQLite and local `workerd`:

~~~sh
uv run --no-project qa/ci_migration_publish_hosts.py
~~~

## Measured local qualification timings

Measured on `2026-12-24` (ARM64 macOS, disposable local hosts, synthetic keys,
loopback HTTP GitHub Releases endpoint):

| Phase | SQLite (`native`) ms | Local `workerd` ms |
| --- | ---: | ---: |
| Stage assets and plugin bundle | 106.7 | 101.0 |
| Enroll listener and run 5 Tix CI checks | 4687.1 | 1098.1 |
| Verify receipts, archive private original, withhold and export statement | 1454.8 | 562.7 |
| Publish with partial failure recovery and idempotent retry | 221.2 | 216.7 |
| Public and archive verify plus `setup.sh` install of both CLI aliases | 464.3 | 448.0 |
