# Branch-scoped RDF and Beads import design

Status is proposed. Both the native SQLite service and the Cloudflare Durable Object should expose the same signed operation. A CLI accepts a destination path and a Turtle graph or Beads JSON file (issue array, single issue, or issue-per-line JSONL). An explicit task sync is a caller-selected Beads operation. Both formats share authorization, atomic commit, conflict reporting, and replay rules. Direct Beads decoding avoids teaching a generic RDF loader how to execute task transitions. A CLI-only converter would still need those semantics on the server.

## Identity and records

Bind each source collection to a stable caller-supplied source ID and destination within one project. Match Beads issues by external issue ID within that binding. Preserve all original fields and per-dependency metadata. Materialize tasks and blocking dependencies for the scheduler. An RDF record is a graph document identified by its source binding. Supply the three repository files as separate source graphs; shared IRIs retain their identity across the collection. Compare its parsed graph up to RDF blank-node isomorphism, independent of Turtle ordering and prefixes. Preserve complete RDF terms on export. A partial Beads file affects only the included issues. Missing issues never imply deletion. For each included issue an explicit dependency list replaces its imported dependency set, including an empty list. An omitted list preserves it. Independently created edges retain their provenance.

## Conflict resolution

A changed source record and a different current representation of its importable fields constitute a conflict, even on the second upload with no intervening local edit. First import creates the record. Matching content is an idempotent skip regardless of policy. Compare task title, lifecycle, imported attributes, and source-managed dependencies; ignore local-only runtime bookkeeping. Keep the source revision, last applied projection, and local modification time transactionally, so replaying a stale file after a local edit is detected. Native writes affecting that projection must update its revision. Reject collisions with unrelated native records under every policy.

| Policy | Result for different content |
| --- | --- |
| Conflict on change | Reject the batch. Default for an ordinary import. |
| Trust the import | Apply the incoming importable fields and source-managed edges. |
| Trust Tixology | Keep the existing record and its dependencies. Create missing records. |
| Last updated | Apply the record with the later effective timestamp. Reject the batch on a tie with different content, or if either timestamp is unknown. Proposed default for explicit task sync. |

Use the source's Beads updated_at or an explicitly supplied RDF graph revision time, parsed as an offset-aware instant. Import arrival time cannot establish when source content changed. After accepting a source record, retain its source time for comparisons until a local edit advances the local revision. Equal content never advances a content timestamp solely because of a retry. Conflicts return only authorized record identifiers and reasons. Success reports created, updated and skipped counts.

## Boundaries and lifecycle

Every mutation must be below or at the selected branch and pass the caller's current path-specific write or append checks. Resolve local references using project-scoped identities. Check read access for existing endpoints, including external-to-branch task dependencies, and filter links at subsequent read and export. Keep original input containing such links behind the same visibility rules. An unreadable local target and a missing target produce the same response. Foreign project node IRIs are rejected. Other external IRIs are inert data. A triple describing a canonical local node as subject requires authorized mutation within the destination. Claims expressed by RDF never create authority. Check permissions even on records that a trust policy would skip.

Preserve closed tasks' source completion times. Imports do not mint grants, identities or leases from owner fields. Reject changes to actively leased tasks and changes that violate dependency readiness, cycle checks or immutable history, under every policy. Validate the complete proposed state and commit once with authorization and revision checks inside the transaction. Concurrent writes must serialize or fail cleanly. Publish watch effects only for committed native task changes. Bound body size, decoded record/triple count and parsing work on both runtimes. Unsupported input formats, ambiguous identities and malformed input fail without partial writes.

## Acceptance

Run a shared signed HTTP fixture on SQLite and workerd covering all four policies with mixed batches, duplicate uploads, concurrent native editing, stale/equal/missing times, offset-equivalent timestamps, access revocation, invisible dependencies, forged paths, lease conflicts and rollback. Import the repository Turtle graphs and compare the exported triples for RDF equivalence. Import the seven Beads issues twice and verify six directed dependencies, original closed times and zero ready tasks. Measure both adapters with representative and configured-limit batches and record the limits, latency, and memory or runtime constraints alongside the results.

## Protocol and matching decisions

Use signed POST /imports with a JSON envelope carrying destination, source, format (turtle or beads), content as a UTF-8 string, optional policy, optional sync flag and optional RDF updated_at. Sign the entire request using the host's existing write authentication. Use 200 for a committed batch, 400 for malformed input, 403 for denied destination access, 404 for unresolved referenced nodes, 409 for conflicts and 413 for limit failures. Validate destination grants and reference visibility before returning record-specific diagnostics.

Keep a unique mapping keyed by project, destination, source and external ID. For new Beads issues derive an opaque native ID from the SHA-256 of the length-prefixed UTF-8 tuple, with a fixed import namespace, and place its path directly below the destination. Native ID or path collisions with unrelated records fail under every policy. Version one has no adoption operation. Resolve a dependency first within the same source binding (including this batch), and otherwise by exact native ID with a read check. Missing endpoints fail the entire batch. Compare current importable fields directly against the candidate obtained after applying omitted-field rules to the current projection. The stored baseline tracks provenance. A skip never changes that baseline or the comparison clock. Check leases for actual writes after visibility checks. No-op or policy skips leave leased tasks untouched.

Store RDF as separately owned assertions per source graph. Replacing a graph retracts only that source's previous assertions. Blank nodes have graph-local identity. RDF import grants no operational meaning to a native task or permission predicate. Filter entire triples containing unreadable local terms in any position, including predicates and datatype IRIs, and never expose unfiltered raw input through a generic node read. Apply equivalent per-reference filtering to Beads dependency metadata. No cross-project reads or writes are supported.

An explicit policy always wins. The sync flag only selects the Beads sync default and is invalid for Turtle. After a local edit the comparison clock is the server timestamp of the committed local revision. Compare instants at stored precision; last-updated assumes accurate clocks and can favor a skewed source. Cover skew explicitly in tests. Apply transport limits and authenticate before processing the payload; after syntax checks and destination authorization, check target visibility before reporting conflicts.

Include an open prerequisite, an open blocked task and a task whose prerequisite has closed. Assert the second Beads run reports zero created, zero updated and seven skipped. Exercise partial imports, empty versus omitted dependencies, native ID and path collisions under all policies, equivalent Turtle with renamed blank nodes and reordered triples, and replacement of a graph that shares assertions with another source.
