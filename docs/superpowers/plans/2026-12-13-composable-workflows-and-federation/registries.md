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
