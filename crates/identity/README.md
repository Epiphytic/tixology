# Evidence interchange

Use `tixology_identity::evidence` to sign and verify a scoped Tix decision.
Use the GitHub CLI adapter below to verify a GitHub artifact attestation.
These are separate evidence profiles.

## Tix decision v1

The signed payload is an in-toto Statement v1 with one subject. The subject
has the exact artifact name and one lowercase SHA-256 digest. The predicate
URI is `https://tixology.dev/attestations/decision/v1`. The predicate binds
the project, workflow digest, policy digest, tix and revision, artifact event,
repository, base and head commits, action, operation ID and environment.
It also binds the provider's x-only Nostr public key and version, grant,
optional upstream receipt digest, decision, issue time, expiry and receipt
reference. [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)

The DSSE payload type is `application/vnd.in-toto+json`. Compute the DSSE
pre-authentication encoding from that type and the original payload bytes.
Hash the encoding once with SHA-256. Sign the 32-byte hash with raw BIP-340
Schnorr. The envelope has one signature. The signer emits compact UTF-8 JSON
in the profile's field order. The verifier accepts standard or URL-safe
base64 and verifies the decoded bytes before it parses the statement.
[DSSE protocol](https://github.com/dsse-lf/dsse/blob/master/protocol.md)

Get the `Authority` from a trusted policy and the current grant. Supply its
exact expected subject, scope, signer, provider version and authorized time
window. Key selection uses the trusted x-only public key. `keyid` is an
unauthenticated hint. Use Unix seconds with exclusive expiry. The vote must
be current and within the authorized window. Keep both original byte
representations returned by `verify_decision` with the restricted evidence.

`sign_decision` takes the authorized Nostr secret and a typed vote. It checks
that the key matches the authority and that the issue time equals the
caller's current time. The signing interface is a Rust library function.

Use one `VoteSet` per subject and fixed decision context. Give `record` the
current time. A fresh signature, changed receipt reference or second grant
for the same signer still counts as one vote. A host that admits evidence
must check current authority and record accepted votes in durable storage.
The in-memory set serves verification and fixtures.

The Tix profile accepts at most 16 KiB of envelope bytes and 8 KiB of decoded
payload. Scoped text fields have a 512-byte limit. An upstream receipt digest
links evidence. Verify the upstream signature with its own trust policy
before an evidence consumer uses it.

## GitHub artifact attestations

Provide the artifact, original GitHub attestation bundle and local Sigstore
trusted root. Get the expected artifact and trusted-root SHA-256 values from
approved references. Supply the exact artifact name, repository, certificate
identity and OIDC issuer, predicate type and source ref and digest.

```sh
python3 -B crates/identity/tools/verify_upstream.py \
  --artifact "$ARTIFACT" --bundle "$BUNDLE" --trusted-root "$TRUSTED_ROOT" \
  --sha256 "$ARTIFACT_SHA256" --trusted-root-sha256 "$TRUSTED_ROOT_SHA256" \
  --subject-name "$SUBJECT_NAME" --repo "$REPOSITORY" \
  --cert-identity "$CERT_IDENTITY" --issuer "$OIDC_ISSUER" \
  --predicate-type "$PREDICATE_TYPE" --source-ref "$SOURCE_REF" \
  --source-digest "$SOURCE_DIGEST"
```

The adapter stages exact file bytes in a temporary directory. It runs
`gh attestation verify` with the local bundle, custom trusted root and the
specified source and signer constraints. It checks the verifier's returned
Statement v1 for the exact subject name and SHA-256. The JSON result records
the verified binding and bundle SHA-256. Retain the original bundle under
that digest. The adapter leaves the inputs intact and uses a credential-free
GitHub CLI configuration. [GitHub CLI attestation verification](https://cli.github.com/manual/gh_attestation_verify)

Input limits are 1 GiB for the artifact, 4 MiB for the bundle and 1 MiB for
the trusted root. The verifier has a 60-second time limit. The adapter reads
at most 16 MiB of verifier output. A nonzero verifier exit, unexpected
subject or unmatched digest produces an error and no verification result.

## Reproduce the test vectors

The published vectors use public disposable test keys. The generator uses
`securesystemslib` for DSSE encoding and `coincurve` with libsecp256k1 for
BIP-340. The Rust test verifies the independent vectors. It also compares a
Rust signature made with fixed test auxiliary bytes to the independently
produced signature. Production signing uses fresh auxiliary randomness.

```sh
uv run --no-project crates/identity/tools/decision_vectors.py
cargo test --locked --manifest-path crates/identity/Cargo.toml
python3 -B crates/identity/tools/test_verify_upstream.py
```

Run the vector generator with `--write` only to update the published vectors.
The adapter tests use a disposable GitHub CLI command stub. The real adapter
uses the installed GitHub CLI to check Sigstore certificates, signatures and
transparency evidence.
