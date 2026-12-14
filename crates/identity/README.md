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

## Consume existing provider results

Use a private local cache and a request from the reviewed provider policy.
The consumer reads public GitHub Actions results and local provider evidence.
Its `eligible` field reports the result of these evidence checks for the
request. The result carries `execution_authorized: false`.

```sh
cargo build --locked --manifest-path crates/identity/Cargo.toml --bin tixology-sign
python3 -B crates/identity/tools/consume_providers.py provider-request.json \
  --cache /path/to/private/evidence.sqlite \
  --decision-verifier crates/identity/target/debug/tixology-sign
```

Set request `format_version` to `1` and use a stable `operation_id` for an
exact retry. The `context` has `project`, `ticket`, `revision`, `repository`,
`base`, `head`, `artifact_sha256`, `artifact_event`, `workflow_digest`,
`policy_digest`, `configuration_sha256`, `inputs_sha256` and `environment`.
Use the current policy and artifact coordinates. Each `providers` entry has
`id`, `kind`, `mode`, `grant`, `max_age_seconds` and `reference`. A grant
string identifies the approved evidence scope for the entry. It gives no
provider or project permissions. The clock uses Unix seconds. Use `--now`
to set a fixed time in a replay fixture.

| Mode | Gate behavior |
| --- | --- |
| `disabled` | Permit the gate without invoking the provider. |
| `advisory` | Show the provider observation. Permit the gate without assigning review credit. |
| `preferred` | Require a positive result. Use the explicit `fallback` only when the primary observation is missing, stale or operationally failed. |
| `required` | Require a positive result from the declared provider. |

A `fallback` has the same fields as a provider entry except `mode`. It has
its own `id`, grant and reference. A negative result is a valid failed check.
A missing result has no completed evidence. A stale result is outside its
freshness window. A failed result follows an operational error such as an
unavailable verifier or network failure. An invalid result has malformed,
substituted or unverifiable bytes or claims. Invalid evidence blocks a
required or preferred entry and does not start a fallback.

### Immutable provider references

- **Actions.** Use `kind: actions`. The reference pins `run_id`, `attempt`,
  `workflow_id`, `workflow_path` and every required `jobs` entry with its
  exact `id` and `name`. The consumer uses the public, credential-free
  GitHub Actions REST endpoints for that attempt. It checks the repository,
  workflow, revision and attempt on the run and binds each required job to
  the same run, revision and attempt. Supply the newly approved attempt and
  job IDs after a rerun. An Actions result is a source check for the pinned
  commit. The configuration and build-input digests scope the local cache.
  Use build provenance to establish the exact checked tree and build inputs.
  [GitHub run attempts](https://docs.github.com/en/rest/actions/workflow-runs#get-a-workflow-run-attempt)
  [GitHub attempt jobs](https://docs.github.com/en/rest/actions/workflow-jobs#list-jobs-for-a-workflow-run-attempt)
- **Independent review.** Use `kind: review`. The reference pins `report`,
  `envelope`, and the independently supplied `authority` as local `{path,
  sha256}` records. It pins `action`, `pr_number` and `excluded_signers`.
  Include the proposer and all non-independent participants in the exclusion
  list. The Tix decision's signed `operation_id` must equal the request's
  operation ID. Its signed action must equal the action in the reviewed
  provider reference. These checks also apply to cached observations and
  review fallbacks. The Tix decision links the exact report bytes through
  the upstream receipt digest. The report has `decision`, `score_hundredths`,
  `blocking_findings`, `rationale` and `links` on the exact repository and PR.
  The score is in hundredths of a point on a ten-point scale. `825` means
  8.25 out of 10. The local result includes the signed reviewer identity and
  a count of blocking findings. The original rationale and findings stay in
  the restricted evidence.
- **SonarQube.** Use `kind: sonarqube`. Export the native response from
  `api/qualitygates/project_status` for the pinned analysis ID. The signed
  pipeline result binds that analysis ID, measured source revision and
  exact response bytes. The consumer reads `projectStatus.status`. `OK`
  passes. `WARN` and `ERROR` are negative results. `NONE` means the gate
  result is missing. [SonarQube Web API](https://docs.sonarsource.com/sonarqube-server/extension-guide/web-api)
- **Trivy.** Use `kind: trivy`. Supply the existing native version 2 container
  image report and the signed pipeline policy result. The consumer checks
  the exact report digest and the image digest in `Metadata.RepoDigests`.
  It uses the producer's `pass` or `fail` decision. It does not derive a
  decision from vulnerabilities or run the scanner. [Trivy reporting](https://trivy.dev/docs/latest/configuration/reporting/)

SonarQube and Trivy use references with `result`, `report`, `bundle` and
`trusted_root` as local `{path, sha256}` records. They also pin `producer`,
`provider_version`, `result_id` and `attestation`. The attestation pins
`repo`, `cert_identity`, `issuer`, `predicate_type`, `source_ref` and
`source_digest`. Use the original artifact filename as the attested result
filename. The supported signed pipeline result uses `format` set to
`tix-provider-result/v1`. It contains `kind`, `result_id`, `producer`,
`provider_version`, `repository`, `head`, `artifact_sha256`,
`configuration_sha256`, `inputs_sha256`, `report_sha256`, `report_reference`
and `observed_at` in Unix seconds. Trivy also needs `decision`. Use this
result record to bind existing pipeline outputs. The GitHub verification
adapter checks the exact result bytes and its upstream signer. The result
identifies an attested pipeline observation. Its signer is the pipeline.
It carries no independent reviewer credit.

### Replay, cache and checks

Keep the SQLite cache private to the consuming operator. The cache stores
the original fetched response or signed evidence bytes and their SHA-256
references. It reuses completed observations before their expiry. A cache
key includes the exact reference, provider grant and mode, policy and
artifact context. Two eligible operations can reuse one immutable upstream
read. A review observation is usable only for its signed operation and
approved action. A cache transaction admits
one fetch for that key at a time. A crash before commit can repeat a
read-only fetch. Failed, invalid, stale and missing observations are
checked again when requested.

Review credit is separate from the observation cache. One verified signer
can hold one credit for a decision scope. The same operation and exact
observation can read back its assigned credit. A different binding,
operation or reissued statement does not earn a second credit. A required
review slot with a duplicate signer remains ineligible. This check also
applies to a preferred provider's review fallback.

The request is limited to 128 KiB. Actions reads one page of up to 100 jobs
and at most 4 MiB per response. Local provider result and report files are
limited to 4 MiB each. The review verifier accepts 16 KiB authority and
envelope files. The consumer uses bounded timeouts for provider reads and
local verification. Keep the precise producer and freshness pins with the
reviewed request.

```sh
PYTHONDONTWRITEBYTECODE=1 uv run --no-project crates/identity/tools/provider_review_vectors.py
python3 -B crates/identity/tools/test_consume_providers.py
```

The offline tests use public disposable keys, a local GitHub CLI command
stub for signed pipeline results, and native JSON response shapes. They
check all modes, changed evidence bytes, reruns, exact PR binding, duplicate
reviewers and concurrent and restarted cache use.
