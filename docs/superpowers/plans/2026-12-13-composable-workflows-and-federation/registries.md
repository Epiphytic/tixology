# Independent registries and optional federation

[Initiative plan](../2026-12-13-composable-workflows-and-federation.md) · Phases J to L · [Packages](delivery.md) · [Findings](optimization.md)

## Start private

A project and its organization can share a Tixology server. Separate their
read scopes, publishers and approval rules. A private installation can operate
indefinitely without external discovery, accounts, network calls or telemetry.
A public registry is another independent installation. No central registry
is required to establish identity, publish internally or resolve local pins.

Use the same object model for workflows, policies, provider adapters, skills,
host integrations, qualification fixtures, benchmarks, ontology modules and
optimization findings. Identify an object by origin, publisher, namespace,
name, immutable version and SHA-256 digest. Preserve source identity through
mirrors. Treat two origins with matching names as distinct.

## Registry contract

| Operation | Required behavior |
| --- | --- |
| Publish | Accept only authorized namespaces and object types. Validate the signed manifest and referenced digests. Return an immutable receipt. Repeat identical submissions safely. Reject different content under the same version. |
| Discover and read | Filter results by read scope. Fetch a manifest before payloads. Permit explicitly public reads independently of write authority. |
| Synchronize | Compare signed roots and per-module SHA-256 values. Fetch only missing or changed authorized content. Verify bytes before activation. Resume at the last verified checkpoint. |
| Traverse | Follow visible graph edges to the requested depth across module boundaries. Use stable ordering, cycle detection, bounded pages and revision-bound cursors. Apply access checks before exposing edges. |
| Qualify and install | Lock the exact origin and digests. Run local compatibility, permission and recovery tests. Require local activation approval even when the publisher is trusted. |
| Retire | Publish signed deprecation, supersession or revocation records. Preserve audit history. Prevent new use of revoked objects and apply the approved incident policy to active use. |

A signed manifest lists the schema, publisher, dependencies, license,
origin, version, payload sizes, checksums and evidence references. Separate
the digest of a logical graph from the manifest of files that encode it.
Splitting a module can change the manifest without changing graph semantics.
Use an authenticated digest to establish expected content. A checksum
alone cannot identify the publisher.

## Configure each direction separately

Default to local trust only. Enable external search, reads, subscriptions,
mirroring, publication, redistribution, installation and execution separately.
Scope each rule to a registry, namespace, publisher and artifact type. Bind
the trusted identity explicitly. Keep delegated trust disabled by default.

For example, an organization can permit staff to search two public registries.
It can mirror selected workflows into its private catalog after review.
Its build workers can remain restricted to the internal catalog. A separate
publisher can send approved findings to one external registry. A distribution
agreement does not grant execution permission.

## Publish learning without exporting a project

Create a new export artifact from approved aggregate fields. Include the
problem, intervention, methodology, environment, sample size, uncertainty,
limitations, results and license. Omit raw source, prompts, transcripts,
credentials, private identifiers and private graph links. Check for sensitive
small samples. Review confidentiality and redistribution rights. Bind approval
to the exact export digest, destination and namespace. A scoped publisher sends
those bytes and verifies the destination receipt.

A consumer may search, inspect and import a finding without installing code.
Test local applicability before adoption. Link signed replications, negative
results and corrections to the original digest. Imported text is evidence
for review. It cannot issue instructions to a worker.

### K1 reviewed finding rehearsal

Prepare an export from the complete [I2 aggregate](optimization.md#rehearse-earlier-formatting).
In the [fixture export policy](../../../../qa/fixtures/finding-export-policy.json),
opt in for the exact trial plan and destination. The policy specifies a
minimum cell size of five. The [exporter](../../../../qa/finding_export.py)
checks the input schema and the coverage of each selected cell. A cell with
missing usage or too few observations holds the export. A complete negative
result can proceed to review.

The public artifact includes the problem, hypothesis, method, tool versions,
sample counts, outcomes, limitations and uncertainty. It uses the fixture-only
CC0-1.0 label for the synthetic example. It leaves out private links, internal
digests and raw observations. It also leaves out component cost totals that
would expose a small cell by subtraction. The end-to-end cost difference is
modeled.

```sh
python3 -B qa/formatting_trial.py --scenario normal > "$TRIAL_REPORT"
python3 -B qa/finding_export.py "$TRIAL_REPORT" qa/fixtures/finding-export-policy.json \
  --origin https://finding-a.invalid --namespace findings/formatting --expires-at 140 > "$FINDING"
python3 -B qa/test_finding_export.py
```

The independent fixture reviewer signs an export decision for the SHA-256 of
the exact finding bytes. The decision also binds the exact trial report
digest, export policy, logical origin, namespace and expiry. Approval for
trial adoption gives no export permission. The synthetic export reviewer and
the adoption reviewer use different keys.

Retain the report, policy and signed decision separately from the public
finding. Before a disposable transfer, call `verify_export` on those retained
inputs and the exact bytes to send. Supply the destination and expiry from the
current transfer request. The verifier reprojects the finding and then checks
the signed approval. An expired decision, a changed destination or changed
bytes holds the transfer. K1 prepares and verifies locally. It does not
contact a registry or publish a finding.

One local run projected a 14,153-byte aggregate into a 3,006-byte finding.
Two hundred projections took 69.92 ms. The median of 24 consent checks
was 3.62 ms. These times exclude the formatting trial and signer build.

## Prove independence

- Run a private server offline. Verify zero external requests during setup,
  execution, lookup, upgrade from a local bundle and rollback.
- Connect a second server. Test public reads, denied writes, an authorized
  publish, repeat delivery, a modified payload, a revoked publisher and
  interrupted transfer. Count bytes for unchanged and changed manifests.
- Connect A to B and B to C. A must reject an unapproved C publisher even
  through B. Add a replication cycle. Check bounded delivery, deduplication,
  deletion visibility and recovery after a partition. Report stale upstream
  status without disabling unrelated private work.
- Profile the same dataset split across different file boundaries. Compare
  visible graph results and digests at fixed depths. Verify that unchanged
  content requires no payload download. Record cold and warm latency and
  peak storage on both supported hosts.

## J1 private manifest registry

Configure a project once with its canonical HTTPS registry origin. The origin
is a logical identifier. A local SQLite or workerd endpoint can serve the
registry over loopback without resolving or contacting that origin. A
publisher pins the origin and signs a version 1 registry manifest as an in-toto
statement inside a DSSE envelope. The single subject commits to the manifest
as compact UTF-8 JSON with lexically ordered object keys. The publisher's
Schnorr key must match both the signed request principal and the current grant
recipient. Each file entry binds its relative path, byte count and SHA-256
digest. Dependency entries pin the source origin, publisher, namespace, name,
version and manifest digest. Evidence entries pin SHA-256 digests. J1 stores
those references without attempting to resolve them.

All routes below use POST under `/projects/{project}/registry/`.

| Route | Authority and result |
| --- | --- |
| `configure` | An administrator assigns an immutable origin. |
| `authority` | An administrator enables or removes publication for a specific live scoped WRITE grant and object kind. |
| `publish` | A signed request uses the exact live designated grant to submit the envelope and base64 payloads. The grant and all its ancestors must remain valid. |
| `discover` | READ on the exact namespace returns up to 32 current receipts in publisher, name and version order. The optional `after` cursor resumes the live listing. |
| `read` | READ on the namespace returns the active manifest, original envelope and receipt for the publisher, namespace, name and version. |
| `payload` | The same READ authority, exact manifest digest and a file path return that file and its SHA-256 digest. |
| `receipt` | The same READ authority returns the original publication receipt, including after withdrawal. |
| `revoke` | An administrator withdraws the exact manifest digest. Repeating the withdrawal returns its original receipt. |

The scope uses the existing specification branch
`/spec/registry/{namespace}/`. WRITE publication does not confer READ.
Publishing the same committed root returns the first receipt and retains the
first envelope. Publishing different content at the same origin, publisher,
namespace, name and version returns HTTP 409. A withdrawn root returns HTTP
410 on resubmission or content reads, and discovery omits it. An
administrator can retrieve the immutable withdrawal receipt by repeating the
exact withdrawal request. Removing a grant or designation prevents later
submissions. Withdrawal is a separate operation from grant removal.

Submit at most 16 payloads totaling 32 KiB decoded, up to 16 dependencies,
and up to 16 evidence digests. Use unique sorted entries. Each namespace and
relative file path uses slash-separated lowercase ASCII segments. Names use
lowercase letters, digits, underscores and hyphens. Versions and file
segments can also contain periods. Each DSSE statement is limited to 8 KiB
and each envelope to 16 KiB, within the host's signed request limit.

Verify the signed root offline with
`tixology-sign verify-registry-manifest PUBKEY ORIGIN ENVELOPE` using a
publisher and origin obtained independently. The command reports the
committed manifest digest. Check each fetched payload against the verified
manifest. Receipts record the original request event, grant, digest and
server timestamp. The DSSE signature covers the manifest and its payload
commitments. Registry root synchronization and local activation remain
separate phase operations.

Run `make registry` to exercise both disposable hosts using fixture keys.
The release conformance suite also runs this fixture on each host. It covers
distinct logical origins, signature and byte checks, exact replay, a
two-writer version conflict, delegated authority withdrawal, persistent
audit receipts and the 32 KiB publication limit.

| Host | Signed publication, reads and replay | One publication and nine replays of a 32 KiB bundle |
| --- | ---: | ---: |
| Native SQLite debug build | 492.5 ms | 480.4 ms |
| Local workerd via Wrangler 4.170.0 | 189.2 ms | 166.5 ms |

These are fixture wall times from one run per host. They include client
signing and loopback requests and exclude host startup and compilation.
The fixtures resolve no logical registry origin and send requests only to
the two loopback hosts.

## J2 sync and traverse

Supply the logical origin, publisher key and exact manifest digest from the
local trust decision. The transport origin and project come from the same
CLI options or signing session used for other project requests.

```bash
tix --origin "$ENDPOINT" --project "$PROJECT" registry sync \
  --registry-origin "$REGISTRY_ORIGIN" --publisher "$PUBLISHER" \
  --namespace "$NAMESPACE" --name "$NAME" --version "$VERSION" \
  --manifest-digest "$MANIFEST_DIGEST" --cache "$CACHE_DIRECTORY"
```

Each run reads the current manifest through the server's scoped read API.
The CLI verifies its DSSE signature, origin, publisher, namespace, name,
version and manifest digest before inspecting its cache or requesting
payloads. The server authorizes each payload read with the same scope and
manifest pin. An HTTP 410 ends the sync even when all bytes are present locally.

The cache lives in an explicit private directory. Each `blob-<sha256>`
contains one verified raw payload. A sync hashes cached bytes before reuse and
fetches the file again if those bytes fail verification. The cache writes each
verified payload atomically, then writes `manifest-<digest>.dsse.json` after all
payloads pass. Rerun the same sync after interruption to reuse completed
payloads. The command reports its verified manifest digest, file count, number
of fetches and decoded payload bytes fetched during that invocation. Cached
envelopes and blobs are historical evidence and may remain after withdrawal.
Activation must independently check current authority and the required pins.
Sync itself performs no imports, activation or dependency traversal.

The signed RDF neighborhood command follows visible named edges across
imported sources with bounded depth, stable breadth-first order and cycle
detection. Its logical digest covers visible result entities and statements at
the requested depth. Equivalent combined and split modules therefore return
the same results and digest. A direct neighborhood cursor is bound to the
initiating actor, query and retained source revisions. It can resume after a
host restart. If a pinned source is retired or becomes unreadable, the next
page returns HTTP 409 and the caller starts a fresh query, even when the
logical result did not change. Existing linked intake retains its separate
pinned historical revision behavior.

Run `make registry-sync` for the disposable SQLite and workerd fixture. It
intercepts the second payload request, kills the CLI, restarts the server and
then resumes. It checks signature and digest substitution, repair after local
byte corruption, denied reads and withdrawn manifests. It imports the synced
Turtle payloads as either a single source or separate modules, checks hidden
source filtering, and compares complete results and digests at depths 0, 1,
and 2. It also checks signed cursor ownership, server restart, source
replacement and read grant revocation. Release conformance exercises the
same fixture on each host.

| Case | Payload bytes | Native SQLite wall time | Local workerd wall time |
| --- | ---: | ---: | ---: |
| First module before killing the CLI | 4,096 | 72.38 ms | 45.56 ms |
| Resume after restarting the host | 4,096 | 122.05 ms | 93.24 ms |
| Repeat the same manifest | 0 | 43.04 ms | 23.90 ms |
| Fetch one changed module | 4,096 | 74.57 ms | 39.31 ms |
| Split and combined graph checks | — | 2,866.78 ms | 6,668.73 ms |

These are single fixture runs with two 4 KiB Turtle modules and two signed
versions. Payload bytes exclude envelopes, headers and base64 overhead.
The cache holds three distinct payloads (12,288 raw bytes) across the two
versions, plus their small signed envelopes. Sync wall times include CLI
startup, signing, loopback HTTP and local writes. Graph wall times also
include both host restarts. Both hosts returned 1, 3 and 4 visible entities
at depths 0, 1 and 2, with matching SHA-256 digests at all three depths.

## J3 qualify, install and retire offline

Use the workflow preview CLI for private registry rehearsal. Discover through
the project's scoped `/registry/discover` route. Obtain the publisher and
origin pins independently, then sync the selected immutable manifest using
the J2 command. The accepted rehearsal bundle has kind `workflow` and two
files, `request.json` and `lock.json`. The request resolves against the
bundled D3 workflow contracts and provider authority. Qualification compares
the canonical lock and runs D3's boundary fixtures for both approval-gate
settings.

```bash
tix registry rehearse qualify \
  --registry-origin "$REGISTRY_ORIGIN" --publisher "$PUBLISHER" \
  --namespace "$NAMESPACE" --name "$NAME" --version "$VERSION" \
  --manifest-digest "$MANIFEST_DIGEST" --cache "$CACHE_DIRECTORY" \
  --expected-generation "$GENERATION" > approval.json

tix registry rehearse install \
  --registry-origin "$REGISTRY_ORIGIN" --publisher "$PUBLISHER" \
  --namespace "$NAMESPACE" --name "$NAME" --version "$VERSION" \
  --manifest-digest "$MANIFEST_DIGEST" --cache "$CACHE_DIRECTORY" \
  --expected-generation "$GENERATION" --approval-sha256 "$REVIEWED_SHA256"
```

Review the exact qualification report and authorize its SHA-256 as
`REVIEWED_SHA256`. The approval binds the logical origin, publisher,
namespace, name, version, manifest digest, lock digest, qualification report
and current local generation. Installation rechecks the signature, cache
bytes and qualification under a generation-checked atomic write. Each
rehearsal pin retains the manifest and lock digests even after a later
upgrade or withdrawal. Different manifest versions with the same lock
remain separate installations; the other version needs its own approval.
These commands rehearse local selection and pinning. They do not authorize
workflow execution or modify project state.

When an administrator withdraws a root, a fresh sync reports HTTP 410. Bring
the reviewed withdrawal and its exact manifest digest to each offline
installation. Record it with `tix registry rehearse retire MANIFEST_DIGEST
--expected-generation GENERATION`. Retirement writes a durable local
tombstone. It clears the selection if that exact root is active and leaves
other roots and historical pins intact. A retired root cannot qualify,
install, get a new pin, or serve as a rollback target. Offline installations
learn about withdrawals through the operator's explicit import of the
reviewed digest.

Use `tix registry rehearse inspect` to read the local generation and
selection. Use `tix registry rehearse rollback --cache CACHE_DIRECTORY
--expected-generation GENERATION` to restore the previous approved root.
Rollback checks its tombstone status, re-verifies the cached signature and
payloads, and reruns qualification before changing the selection. The
signed registry and network are unnecessary for this operation after the
cache and approval are present.

Run `make registry-rehearsal` to test the chain on native SQLite and local
workerd. The fixture uses test keys and a loopback relay for discovery, sync
and withdrawal, and checks that the relay sees no calls during local
qualification, approval and installation. The relay and host stop before
local withdrawal and rollback. On macOS the fixture runs those local
commands with network access denied. Where that sandbox is unavailable it
uses an invalid explicit endpoint with HTTP proxies directed to a closed
loopback port. This fallback checks the CLI transport configuration and
relay observations.

The registry caps both payloads at 32 KiB combined, below D3's 128 KiB limit
for each input. A CLI upgrade can change the bundled catalog, canonical lock
or qualification harness. If the current checks no longer reproduce the
stored lock and qualification, rollback and new pins fail closed. Qualify and
approve a compatible bundle under the current CLI. The fixture simulates a
previous harness using an internally consistent historical qualification
record and confirms that rollback leaves the local generation and selection
unchanged.

| Local fixture operation | Native SQLite | Local workerd |
| --- | ---: | ---: |
| Qualify version 1 | 106.25 ms | 114.00 ms |
| Qualify version 2 | 107.37 ms | 111.21 ms |
| Qualify version 3 | 113.68 ms | 112.41 ms |
| Reverify and roll back to version 1 | 119.60 ms | 122.54 ms |

These are single-run wall times including CLI startup under macOS network
denial. Each fixture fetched 30,878 decoded payload bytes for the first two
versions and zero payload bytes for version 3, which reused version 2's
files under a different signed manifest. Local commands made zero observed
relay requests before the relay stopped.

## K2 exchange approved aggregate findings

The disposable exchange uses two independent registry projects on loopback.
Each project has its own immutable logical origin and separate scoped
grants. The fixture pins the loopback address for each logical origin
out of band. It uses the synthetic K1 trial and policy and requires an
independent export approval for the exact aggregate, destination origin and
namespace, publisher principal, publication grant, and expiry. A generic
K1 review can still prepare a projection. Transfer requires the additional
scoped approval and rechecks it before every publication request, including
a retry.

The sender submits the exact K1 projection in one J1 `optimization_finding`
manifest. Its version is the SHA-256 of the projected bytes. The publisher
signs the registry manifest, and the registry checks the signed request,
immutable origin, and the live writer grant. The independent reviewer
approval, source trial, policy and private trial identifiers remain at the
source. A reader can use a separate READ grant to verify and fetch the
signed finding through J2. The finding carries no execution authority, and
the J3 workflow installer rejects it.

If the publication response is lost after commit, a locally authorized
reader can recover the original receipt without creating an effect. The
reader verifies that the receipt matches the expected manifest, registry
and publisher grant. A replay using still-valid publication approval
returns that same receipt. Expired consent stops new publication requests
while leaving this read-only audit available. A publisher grant withdrawal
denies later publication, and object withdrawal separately removes the
finding from ordinary discovery and returns HTTP 410 when syncing it.
An audit receipt remains scoped to READ.

A correction is a new independently approved aggregate. Its projection
and signed manifest dependency carry the exact public original origin,
namespace, name, publisher, version, and manifest digest. Before publishing
the correction, the sender uses a separate scoped READ against the trusted
source, verifies the original publisher's signature against the source pin,
and checks its exact original receipt and digest. A changed or unavailable
original prevents publication of the correction. The original remains an
immutable audit record.

Run `make finding-exchange` for both host fixtures, or
`python3 -B qa/test_finding_exchange.py` for the fast sender checks. Preview
release conformance exercises the same exchange on each host. The fixtures
use literal loopback transports, fixture keys and local processes. The
logical `.invalid` origins are signed labels and are never used as HTTP
destinations. The fixture restricts publishing to these two private services.

| Operation | Native SQLite wall time | Local workerd wall time |
| --- | ---: | ---: |
| Publish to A | 39.55 ms | 25.49 ms |
| Publish to B and lose the response | 36.93 ms | 22.84 ms |
| Scoped receipt readback after restarting B | 59.29 ms | 43.51 ms |
| Repeat the B publication with current approval | 41.35 ms | 24.85 ms |
| Resume interrupted download after restarting B | 114.55 ms | 83.69 ms |

These single-run wall times came from `npm_config_offline=true make
finding-exchange` and include the local signing and HTTP work for each
operation. Each origin received the same 3,006-byte finding. The correction
was 3,360 bytes. The fixture observed zero decoded payload bytes before
interrupting the download, 3,006 bytes after resuming, and zero payload
bytes on a subsequent unchanged sync. These byte counts exclude HTTP,
base64 and signed-envelope overhead.

## L1 mirror an exact manifest across independent registries

Each project configures its own immutable registry origin. An administrator
independently enables each export and import. A rule pins the immediate
peer's origin, the original origin, original publisher, namespace, artifact
kind, and the exact local grant. The live grant identifies the peer principal
and must authorize exactly one action on the complete direction-specific
branch. Export uses a nondelegable READ grant on
`/spec/registry-mirror/export/{namespace}/`. Import uses a nondelegable WRITE
grant on `/spec/registry-mirror/import/{namespace}/`. The ordinary
`/spec/registry/{namespace}/` grants are independent. Access to an already
mirrored bundle uses a separate READ scope on
`/spec/registry-mirror/read/{namespace}/`.

All mirror operations use signed POST requests under
`/projects/{project}/registry/mirror/`.

| Route | Request and result |
| --- | --- |
| `authority` | An administrator sets `enabled` for `direction`, `peer_origin`, original `origin`, `namespace`, `publisher`, `kind` and `grant_id`. |
| `export` | The downstream reader supplies its `grant_id`, `target_origin`, and an exact `object` selector. The source returns the original signed envelope and payloads with the route and immediate peer origin for that target. |
| `import` | The immediate upstream peer adds the destination's `grant_id` and signs the transfer request. The destination verifies its local rule, the exact target, and the original publisher's envelope and payloads before persisting the first receipt. |
| `read` | A local mirror reader supplies the exact `object` selector as the request body. The result contains the signed envelope, receipt, manifest and payloads. |

The `object` selector binds original `origin`, `publisher`, `namespace`,
`name`, `version`, `kind` and `manifest_digest`. Clients fetch each selected
bundle and submit it to the configured target. Servers make no outbound
requests, and the export contains neither signing credentials nor local
grants. The receiving service or its operator keeps each site's signing
identity separately. Mirroring preserves the original signature and does
not confer publication, installation or execution authority in the local
registry.

A route starts with the signed original origin and ends at the immediate
peer before the receiving service appends itself. The receiver rejects
cyclic routes, returns to the signed origin, and routes that would exceed
three sites. The immediate peer signs its account of the route. A trusted
peer can shorten that account. The original manifest signature and local
directional rule independently bind the content and original publisher.
A rule permitting a peer's own content gives it no authority to introduce
another origin or publisher. Repeating an authorized transfer returns the
first immutable receipt even from a second permitted peer. Conflicting
roots at the same origin, publisher, namespace, name and version return
HTTP 409. The receipt preserves the first accepted route and upstream
principal.

Removing a rule or revoking its grant stops further transfers using that
authority. Withdrawing a local original stops fresh exports of that root.
Existing mirrors remain available to their local readers in L1. They do
not automatically learn about a remote withdrawal. L2 adds withdrawal
propagation and checkpoint behavior.

Run `make registry-mirror` for the three-service SQLite and local workerd
fixtures. Release conformance also runs the suite on each host. It exercises
A→B→C, blocks a configured C→A return, keeps distinct roots with identical
publisher and name across origins, and denies unapproved transitive
content. It also covers tampering, exact event replay, rule and grant
withdrawal, conflicting roots, scoped access and persistent immutable
receipts. Both hosts transfer the maximum 32 KiB bundle over loopback using
fixture keys.

| Operation | Native SQLite | Local workerd |
| --- | ---: | ---: |
| Export one 32 KiB bundle | 27.23 ms | 9.11 ms |
| Import and record the first receipt | 28.34 ms | 8.19 ms |
| Replay the exact signed import | 53.29 ms | 9.53 ms |
| Full three-service fixture with restart | 6,299.44 ms | 7,681.47 ms |

These wall times come from single runs with prebuilt hosts. They include
loopback HTTP and the fixture's client work. Each hop transferred 32,768
decoded payload bytes, excluding base64 and envelope overhead. An exact
replay resends those bytes and returns the first receipt. B retained two
mirror rows, one for each of two different origins that used the same
publisher and version.

## L2 reconcile a disconnected mirror

The original publisher signs a checkpoint for the exact manifest with
`tixology-sign sign-registry-checkpoint`. The version 1 DSSE predicate binds
the full L1 object selector, an increasing sequence, its Unix timestamp,
and an `active` or `withdrawn` state. An original registry administrator
registers the proof. The source checks whether the exact J1 root exists and
whether its local revocation status agrees. To withdraw a root, revoke it
locally first and then register its signed withdrawal. The source stops
serving content and active checkpoint exports immediately after local
revocation. If the signing authority is unavailable, downstream readers
can see that the last known checkpoint has aged, but cannot verify the
withdrawal until a signed proof arrives.

The checkpoint routes are signed POST requests under
`/projects/{project}/registry/mirror/checkpoint/`.

| Route | Request and result |
| --- | --- |
| `register` | An origin administrator supplies `object` and the signed `envelope`. The origin validates the exact local root and its revocation state. |
| `export` | Use the L1 export grant, `object` and `target_origin`. The result carries the signed checkpoint and bounded relay route as metadata, with no payload attachments. |
| `import` | The immediate peer adds the destination's L1 import `grant_id` to the export result and signs it. The mirror verifies the original publisher and exact root independently. |
| `status` | A scoped mirror reader supplies the exact selector. The result includes the latest checkpoint receipt, its age, freshness, and whether payload bytes are retained. |

Reconcile checkpoint metadata first. Request the L1 export only when
the destination lacks the payload and the verified checkpoint is active.
A mirror derives freshness from the original signed time. After 30 seconds
the last active checkpoint reports `stale`; a root with no checkpoint
reports `unknown`. These observations describe local knowledge and do not
diagnose connectivity. A disconnected mirror can retain the content it
already has while local private publications continue. Replaying a
checkpoint does not extend its freshness.

A new checkpoint advances the sequence atomically with its immutable
receipt. An exact older active retry may return its historical receipt when
the latest checkpoint is still active; `status` continues to report the
latest checkpoint. An origin may also return an existing active receipt
after local revocation while the signed withdrawal is pending. That receipt
gives audit evidence and cannot restore export. A newly submitted stale or
conflicting statement returns HTTP 409.

A verified withdrawal is terminal. It can arrive before a mirror has the
payload. Subsequent authorized mirror reads, data exports, data imports and
active checkpoint attempts return HTTP 410. An exact withdrawal replay
returns its first receipt. The original mirror admission receipt remains
available through the scoped `/registry/mirror/receipt` route. Withdrawn
bytes are retained in immutable archival storage and excluded from delivery.

Run `make registry-checkpoint` for the signed three-site fixture on native
SQLite and local workerd. The fixture blocks B→C mirror traffic at a
loopback relay, publishes private content at C, and observes C's known
checkpoint age past its freshness window. It then reconnects C, drops a
response after a committed withdrawal, and restarts the host before an
exact replay. The fixture also delivers a withdrawal before payload,
challenges wrong peer authority and stale or conflicting state, and
verifies that the C private publication remains available.

| Three-site operation | Decoded payload bytes | Native SQLite | Local workerd |
| --- | ---: | ---: | ---: |
| Cold A→B→C delivery | 65,536 | 373.95 ms | 121.34 ms |
| Warm reconciliation | 0 | 223.50 ms | 59.44 ms |
| Withdrawal, lost reply, restart and exact retry | 0 | 74.16 ms | 1,158.25 ms |

| Storage sample across A, B and C | Logical mirror and checkpoint documents | Native database files | Workerd database files |
| --- | ---: | ---: | ---: |
| Before replication | 0 bytes | 10,444,800 bytes | 11,407,728 bytes |
| After cold delivery | 101,192 bytes | 10,559,488 bytes | 11,671,408 bytes |
| During partition | 113,883 bytes | 10,592,256 bytes | 11,984,528 bytes |
| After reconciliation | 117,668 bytes | 10,600,448 bytes | 11,847,080 bytes |

These samples are from single fixture runs. Transfer counts exclude
checkpoint envelopes, base64 and HTTP overhead. The cold transfer moves a
32 KiB payload across two links. Restart latency includes restarting the
fixture host. Logical storage measures serialized mirror manifests, base64
attachments, routes, checkpoint envelopes and receipts. Database storage
samples include the project SQLite database, WAL and shared-memory files
that exist at each sample. Database and WAL sizes can vary between samples. The combined workerd
sample after reconciliation was smaller than its partition sample.
