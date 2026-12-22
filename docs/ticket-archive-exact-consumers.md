# Exact ticket document consumers

The live archive projection retains searchable metadata and may contain an
excerpt generated from an archived description. Consumers that promise the
full ticket document must hydrate an authorized original or return an
unavailable result. The projected JSON cannot stand in for that original.

## Scoped failure behavior

Forest, subtree and neighborhood exports check only the authorized nodes
selected for serialization. If a selected ticket has a cold reference, the
request returns HTTP 503 without a partial graph. A cold ticket that appears
only as a boundary remains a boundary. An unreadable root still returns
404. An unrelated subtree can still export in JSON-LD, YAML or Turtle.
External graph clients, including the dashboard projection and consumers
that derive federation exports, inherit this behavior from the export
endpoint.

Ticket edit proposals check the exact target before reading a before image
and again before applying an approval. If a ticket is archived after
proposal submission, the review returns HTTP 503 and the proposal remains
pending for retry after recovery. A follow-up can still use a readable
parent's identity, path and version without reading its original document.

Task responses that return a readable document and live execution brief
references fail closed on cold tickets. An ID-only task response remains
ID-only. Work revision creation cannot pin a projected document as an
original. Already stored work revisions and frozen execution brief content
retain their existing behavior. A ready task must be open, while a cold
reference requires a completed, closed ticket. The archive SQL fence
prevents a cold ticket from reopening until restoration. Ready queue scans
continue to use that invariant.

Search and summary indexes continue using the hot projection. Task status
and metadata-only dependency references do not require recovery. The linked
claim context query reads full records from the specification and history
trees. The frozen RDF import export, mirror snapshot and related deliveries
use stored RDF graphs. Their native node lookups check visibility and do
not serialize the ticket document.

## Qualification and limits

The domain test runs the production schema on SQLite. The local workerd
projection harness runs the same checks through the disposable R2
qualification path after the ticket has been compacted. The fixture holds
full forest, subtree and neighborhood exports in all three formats. It
still reads an unrelated subtree and completed task status, and rejects an
unauthorized subtree root. The SQLite suite also checks that an interrupted
proposal remains pending and succeeds after exact restoration.

The queries that load selected nodes also check the archive table by
primary key. The depth-zero SQLite test used five SQL statements and
497 VM steps both before and after adding 5,000 deeper nodes and 5,000
unrelated nodes. Loading the 5,002 readable nodes in the forest took
43 statements and 130,698 VM steps. The previous batch guard used
83 statements and 91,119 VM steps for the same forest. The indexed check
reduces calls to the database and increases work per returned row.

To measure the selected-node query on in-memory SQLite, run

```sh
cargo test --locked --manifest-path crates/domain/Cargo.toml --lib \
  profile_exact_export_node_batches -- --ignored --nocapture
```

In a local debug build, 100 iterations of 512 nodes in four batches took
168.4 ms for hot nodes and 167.2 ms with one archived node in the last
batch. The measurement includes node loading and excludes graph serialization.

Exact consumer hydration can replace these temporary failures later.
Ordinary foreground detail hydration is a separate host path. Direct
forest edits and import sync continue to rely on the write fence until
their restore or retry behavior is wired. Admission to unattended
compaction still requires the other retention, recovery and activation
checks described in [ticket archive hot projection](ticket-archive-projection.md).
