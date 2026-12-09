# Repository ontology synchronization

Git stores editable Turtle modules. Tix stores committed RDF revisions. A pull produces a Git patch for review. The operator decides whether to apply it. A push uses the existing signed publication policy. History snapshots remain immutable.

## Checksums

Use SHA-256 over explicitly versioned encodings. The repository manifest lists each permitted relative module path and the SHA-256 of its exact bytes, in ascending UTF-8 path order. Specify the encoding with literal test vectors, including its lengths and separators. Include the roots and their imports. Validate paths with the existing local ontology resolver.

Track the graph content separately. Two repositories with the same assertions must produce the same graph checksum after a statement moves between existing modules, a prefix changes, or a blank node is renamed. Preserve RDF blank-node scope and keep each connected blank-node component together. Reject a computation that exceeds the existing work limits. Record the checksum profile, source and committed revision alongside each digest.

The service must verify submitted content before it advertises a checksum. Commit data and verified metadata together. The authorized check for a known revision reads stored metadata. A repeated check transfers zero ontology payload bytes. Recheck authorization before returning metadata. Use a bounded upgrade path for older revisions that have no verified checksum.

## Push and pull

Pin the last agreed repository manifest and tix revision. When only Git changed, send changed content under the existing version precondition and verify the resulting receipt. A retry after a lost response must return the original result. Keep the former revision accessible while a transfer is incomplete.

When tix changed, compare the agreed base, current local files and committed remote changes. Emit a deterministic patch against the local tree. Preserve bytes in untouched modules. Keep statements with their existing owner. For a new subject, use an explicit module mapping if available, otherwise use a documented incoming module for that graph. Keep blank-node components intact. Report overlapping changes or ambiguous ownership with their affected paths and subjects. Leave the checkout unchanged on conflict. Update the agreed base only after the reviewed result matches the committed revision.

## Retrieval

Use the signed D1 query with a root, permitted predicates, direction and depth. Count RDF relationship hops across module boundaries. At depth zero, return the root's properties and visible references. Apply the existing breadth-first order, cycle, permission and paging rules at greater depths. Treat external IRIs as references. File provenance is available separately for repository sync.

Define a stable encoding for the authorized result and return its SHA-256. Bind its validator to the query profile, pinned revision and effective read scope. A client with a cached result can revalidate without a graph export. A new query can read the bounded indexed neighborhood. A cached checksum alone cannot authorize a subsequent request.

## Implementation and acceptance

1. **Source manifest and reverse patch.** Extend the repository ontology tooling using its local import resolver. First test two modules, then move one statement between them and rename blank nodes. Require changed file checksums and the same graph checksum. Test a new subject, duplicate ownership, concurrent edits, and `git apply --check` against a clean checkout. Apply the patch to a disposable clone and compare the resulting RDF with the intended remote graph.
2. **Committed metadata.** Extend the signed RDF import interfaces shared by SQLite and workerd. Test a no-op status check with payload reads disabled, changed content, wrong digests, denied scope, legacy state, and concurrent compare-and-set. Verify direct, staged and approved proposal commits. Coordinate any new migration with C3.
3. **Normal sync command.** Add check, push and patch-producing pull operations through the existing client. Preserve installation and legacy fallback behavior. Exercise the installed command on both hosts, including interruption, a stale peer, retry and conflict. Report transferred bytes and unchanged-content reads.
4. **Traversal and verification.** Run the D1/D2 fixture across module boundaries on both hosts. Test depths 0, 1 and 2, cycles, reversed edges, hidden neighbors, pagination, insertion order and a relocation. Require identical authorized results and SHA-256 values across hosts. Verify that a hidden edge cannot be inferred through a checksum. Compare complete fixture graphs independently in E1.
