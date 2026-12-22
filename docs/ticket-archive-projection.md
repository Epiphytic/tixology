# Ticket archive hot projection

The qualified representation removes one reserved top-level payload member
from the current completed ticket document, keeps all other member values
in `nodes.document`, and stores a revision-bound object reference and the
exact original digest in a sidecar. The reserved member is
`_archive_payload` and must be a single JSON string in an object. Reject
duplicate members, ambiguous JSON, missing or empty reserved members, and
tickets without current verified completion and an unchanged source
revision. Require the recovered original to round-trip to the exact
pre-swap document bytes. Keep one copy of the full document in verified
cold storage and no archival full copy in SQLite. The hot JSON contains
no pointer, and the logical node revision does not change at compaction
or restore.

The compaction primitive is synchronous and requires a caller-owned
SQLite write transaction. It consumes a previously verified object
reference, rechecks current revision, path, completion, and source digest
and inserts the pointer and projected document with a single SQLite statement.
The scheduler must also recheck current policy and authoritative retention and access
inside that transaction before calling the primitive. Archive eligibility
remains disabled until that real wiring is complete. Restore authenticates
the supplied original against the stored digest, checks projected state and
revision, verifies the original still projects to the stored hot fields,
restores the exact original and removes its sidecar in one SQLite statement.
Restore also revokes policy approval in that statement. Ordinary sidecar
updates, deletes and replacements are rejected. The internal archive tables
and views are restricted to trusted writers. The domain primitives validate
recovered bytes before invoking the SQL operations.
No cloud I/O occurs in either SQL transaction.

Use the production trigger definitions in the qualification. Ticket facts
used by knowledge search (summary, description, body and aliases),
duplicate detection, claim requirements and every application field
except the reserved member remain in hot JSON. The FTS and duplicate
signal triggers still run on the document update, so verify their output
and include their writes in measurements. The agent-context node trigger
excludes task paths. The claim fence and recheck still see original
requirements. Retention excludes workflow pins and active claims before
compaction. Authorization and dependencies continue to come from
existing node metadata, grants and edges. Verify that their rows did not
change.

For exact-document consumers, the accessor has a hot result or a cold
object reference. It returns exact original bytes only after validating
the revision, authenticated object metadata, and digest. Its caller must
authorize the foreground request before looking up the object and recheck
authorization and source version after the fetch. Keep the primitive out
of the ordinary server routes until every exact-document consumer and
mutation has safe behavior. A closed ticket that reopens cannot safely
accept edits to a projected document; future routing must restore or
return a retryable error before proceeding.

| Consumer | Current document dependency | Before enabling compaction |
| --- | --- | --- |
| Foreground node detail and ticket read | Full document and existing grants | Hydrate after authorization, recheck before return |
| Forest update, proposal, reopen | Full document and expected version | Restore before mutation or require retry |
| Searches and ticket list | Search projection plus sometimes full row | Continue summary index reads; hydrate full-document responses |
| Export and federation | Raw row document in exported graph | Hydrate each authorized node or block export explicitly |
| Mirror and derived delivery | Export and mirror materialization | Resolve the same full snapshot before dispatch |
| Workflow, claim and revision replay | Requirements and sometimes full snapshot | Preserve hot fields and exclude pins, prove full consumers |
| Historical references and audit | Stored history plus current source in some paths | Verify immutable records and check current-source paths |

Phase qualification uses identical migrations on native SQLite and local
workerd SQL storage, with real production triggers and an actual original
payload absent from SQLite between swap and restore. Cover full-byte
retrieval, partial-failure rollback, stale revision, wrong original,
search/duplicate/requirement parity, and unchanged history, permissions and
edges. The gated workerd harness is for qualification and needs no
credentials or live deployment.

## Qualification limits

The projection uses SQLite `json_remove` on strict RFC JSON with distinct
top-level keys. Formatting of the hot JSON can change. The reference
stores the SHA-256 digest of the original bytes, and restore writes those
exact bytes. Bound the entire original to 1 MiB. The reserved member has
no production writer in this phase. A ticket with any work revision row is
rejected because revision history may carry the full original document.
Other replay and context stores remain prerequisites for real eligibility.

Beads imports, proposals, title/priority edits and reopening can otherwise
strand a projected document. The SQL fence rejects writes to document,
revision, path or open state while a cold reference exists. The sidecar
also restricts deletion. Do not remove the fence or drop the sidecar to
roll back a database with cold references; recover the documents first.

The normal host builds do not call the compaction or restore primitives.
The workerd qualification route requires the storage-probe build, loopback
spike mode and the signed operator. It uses temporary SQLite state and a
dedicated local R2 bucket with disposable keys. It verifies the upload
before compacting and fetches and authenticates the object after the
projection transaction commits. The normal host hydration and swap
paths still need integration.
Only enable that phase with an explicit host capability gate in addition
to policy approval. The test checks live SQL rows and trigger projections.
It does not establish erasure from free pages, WAL or point-in-time
recovery history.

Other full-document consumers include next-task and claim responses,
linked context, scoped secret requirements and RDF delivery. Verify each
consumer against an authorized recovered snapshot before enabling the
compaction path. Take the foreground access-coverage write only after
retrieval and the authorization recheck succeed.

On the one-ticket fixture, 6,336 original document bytes become 170 live
document bytes before recovery. Native SQLite reported 10 row changes
for compaction and 13 for restore via `total_changes()`, including
trigger and virtual-table activity. These are local statement-side counts
and do not estimate provider billing, page occupancy, or retained WAL.

## Eligibility before storage changes

Preview and final compaction share indexed witness checks for task work,
claims, replay receipts, handoffs, review, and import state. Migration 0139
materializes identifier and path references for phase-plan, finding capture,
budget finding, and legacy handoff receipts. It backfills old receipts and
maintains the index as receipts change. A well-formed unrelated receipt
does not retain a candidate. An unreadable or unrecognized envelope blocks
eviction until its references can be recovered. This index holds references,
not receipt bodies.

The final compaction call requires the host's serialized write transaction.
It checks the expected policy generation, current approval, project-root
grant coverage, exact node revision and completion, same-generation
foreground coverage, and retention witnesses before the SQL swap. The
swap checks the original digest and current document. No normal host calls
this operation yet.

The description remains hot. The knowledge-search projection in migration
0112 concatenates it into the indexed body, so removing it would change
search. To move descriptions to cold storage while preserving search,
separate search records from the hot JSON and ensure document triggers
preserve the indexed text through compaction, reopen, and restore. Test
the resulting index size and search parity before enabling the host path.
Plan and member fields also stay hot until their readers and schemas are
verified. The reserved payload member remains the qualified shape.
