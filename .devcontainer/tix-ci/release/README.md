# Optional public Tix release approval

Use this offline helper in the trusted release service. It produces one
organization approval over five immutable artifacts. It does not prove
build provenance. Keep verifying the independent Actions attestations.
The current Actions publisher accepts no such sidecar. Do not add it to
that workflow or its asset directory. MCI-09 owns future publication.

## Trust and inputs

Use a dedicated OS account with a private, trusted directory tree on a
local POSIX filesystem. Exclude ACL grants, untrusted writers, tracing,
core dumps, workspace backups and artifact globbing. Run with no network,
no user credentials and immutable inputs. Provision Python 3.11+ and
cryptography 46.0.7 from an approved offline environment. Run the tests
with OpenSSL 3+ before use.

- Provision two independent raw Ed25519 public keys (32 bytes) via the
  approved release policy outside the build, evidence and download.
  One identifies the internal approval authority. The other identifies
  the dedicated organization release service. Never enroll a personal,
  Nostr, agent, GitHub user or developer certificate key. The authority
  must check key custody, non-personal ownership, revocation status and
  disclosure policy before authorizing each exact release. Key bytes
  alone cannot establish ownership. Withhold on any uncertainty.
- Mount only the release service seed (32 bytes, owner-only) in the
  protected signer. Never pass seed bytes on the command line. Do not
  put keys in the repo, runner or public stage. Rotate with new signed
  trust policy and explicit validity boundaries. Pin the release key for
  each version independently of the statement. On compromise freeze
  export, revoke the key and requalify affected releases. Never infer an
  issuer or trust anchor from public inputs.
- Stage exactly four tix binaries for aarch64 and x86_64 Linux and macOS
  plus tix-agent-turn.zip in ASSETS. Use the exact release names in
  `crates/ci-ops/src/release_statement.rs`, no additional Apple attachment. Verify the public tag
  and peeled commit against trusted release records. The caller handles
  artifact content review, reproducibility and signing provenance.
- Keep ARCHIVE separate from ASSETS and OUT. Use a persistent private
  directory per tag with mode 0700, regular single-link files mode 0600,
  and one writer. Preserve the complete signed Tix evidence in original
  without editing it. The approval authority verifies the native signed
  records against their trusted assignments (including tix ci verify
  with independently acquired --trust metadata), confirms the release
  coordinates, digests and release key, then provides approval.sig. Never
  let the build or exporter grant its own approval.

## Wire formats

Canonical bytes are ASCII JSON with sorted object keys, no whitespace or
trailing newline. All hashes are lowercase SHA-256 hex. The statement
contains exactly type (tix-release-approval-v1), repository
(Epiphytic/tixology), tag (stable vMAJOR.MINOR.PATCH), commit (40 lowercase
hex characters) and sha256 (the five fixed names mapped to digests).
Use independently authenticated public coordinates. Never derive public
fields by filtering a private signed document.

The private approval.sig is a 64-byte Ed25519 signature over a canonical
object containing exactly these fields.

| Key | Value |
| --- | --- |
| type | tix-private-export-v1 |
| role | organization-release |
| original_sha256 | Hash of the complete private original |
| release_key_sha256 | Hash of the raw release public key |
| statement | The expected statement object |

The only public bytes are a canonical object with statement and signature
(lowercase hex Ed25519 signature over the canonical statement). No other
envelopes, attachments, certificate chains, linked material, registry
annotations or transparency submissions are supported. The verifier
reconstructs the full expected envelope before signature verification.
It rejects extra bytes, duplicate fields, nested or encoded extensions,
unknown files, wrong key and changed assets. The private audit includes
the authorization, authority and approval hashes, and public envelope
hash. Never expose this mapping.

## Local staging and retry

Use trusted absolute paths. OUT is a fresh isolated staging directory under
an existing private parent. Use canonical paths without symlinks. Trust
pins and their directories must belong to the signer or root and disallow
group and world writes. A root-owned sticky temporary directory may be an
ancestor above the private parent. In the consumer step copy only statement.json
to its own directory and supply independently obtained PIN, TAG, COMMIT and
ASSETS. An independent verifier needs no archive, issuer key or signing key.

~~~sh
tix ci release export-statement --tag "$TAG" --commit "$COMMIT" --assets-dir "$ASSETS" \
  --pin "$PIN" --out-dir "$OUT" --archive-dir "$ARCHIVE" --issuer-key "$ISSUER" --key "$KEY"
tix ci release verify-statement --tag "$TAG" --commit "$COMMIT" --assets-dir "$ASSETS" \
  --pin "$PIN" --statement-dir "$OUT"
~~~

The former Python helper `.devcontainer/tix-ci/release/statement.py` (and
`test_statement.py`) have been retired in favor of the native Rust CLI commands
above (tested by `crates/ci-ops/tests/release_statement_and_bundle.rs`).
`.github/scripts/bundle_codex_release.py` is retained as a deprecated 1-release
compatibility shim for legacy local auto-updaters; new workflows and `setup.sh`
invoke `tix ci release bundle-plugin`.

Check each exit status. On failure withhold the entire optional export,
including pre-existing files. The helper makes no registry, transparency
or upload calls. Before any separate publication verify the exact frozen
stage again, publish only the verified bytes and reject transport metadata
or derived uploads outside the allowlist. Never publish private logs.

A durable tag.audit file (for example v1.50.0.audit) reserves the first
approved mapping before staging. Writers lock the archive directory and
rename a synced temporary file into place. Use a local filesystem supporting
directory locks, atomic rename and fsync. Retry with identical inputs and the same
archive to reproduce the same bytes. Never replace an existing mapping,
key or differing output during retry. After an interruption inspect private
temporary directories and any extra hard links before recovery. A second
link on an audit record blocks verification. Reconcile it against the
trusted authorization before removing a temporary copy. If authoritative
records are unavailable keep the export withheld.
