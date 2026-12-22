# Ticket archive hot projection

Projection version 2 removes a completed ticket's top-level text
`description` from the live JSON. It keeps an authored summary unchanged.
For a missing, null or blank summary it writes an excerpt of at most 160
UTF-8 bytes, ending at a character boundary and appending an ellipsis when
truncated. The generated summary exists only in the hot projection and is
removed or replaced by the exact authored state during restore. A ticket
must save at least 512 description bytes after accounting for the excerpt
and at least 512 bytes in the serialized live document. The original is
limited to 1 MiB. Duplicate members, unsupported ticket schema versions,
non-text descriptions and malformed summaries fail closed.

Migration 0140 adds the projection version and SHA-256 hot-document digest
to the immutable sidecar. Version 1 rows keep the existing
`_archive_payload` projection and can still restore after migration.
Version 2 verifies the stored hot digest and the original object's digest
without recomputing the excerpt. Exact original bytes remain in cold
storage. Compaction and restore preserve the logical node revision.

The compaction primitive is synchronous and requires a caller-owned
SQLite write transaction. It consumes a previously verified object
reference, rechecks current revision, path, completion, and source digest
and inserts the pointer and projected document with a single SQLite statement.
The scheduler must also recheck current policy and authoritative retention and access
inside that transaction before calling the primitive. Archive eligibility
remains disabled until that real wiring is complete. Restore authenticates
the supplied original against the stored digest, checks projected state and
revision, verifies the hot digest or the legacy projection,
restores the exact original and removes its sidecar in one SQLite statement.
Restore also revokes policy approval in that statement. Ordinary sidecar
updates, deletes and replacements are rejected. The internal archive tables
and views are restricted to trusted writers. The domain primitives validate
recovered bytes before invoking the SQL operations.
No cloud I/O occurs in either SQL transaction.

The production knowledge-search triggers rebuild the index using the hot
JSON. A ticket remains searchable by title, summary or excerpt, body and
aliases. A word found exclusively in the cold portion of the description
is searchable again after restore. The same restriction applies to
full-text duplicate matching. Exact duplicate signals, execution
requirements, policy audit state, grants and edges remain in their
existing representations.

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

The projection uses SQLite JSON functions and may change hot JSON
formatting. A ticket with work revisions remains ineligible because those
revisions may carry the full original. Other replay and context stores
remain activation prerequisites.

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

On the one-ticket description fixture, 6,524 original document bytes become 300 live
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

Plan and member fields stay hot until their readers and schemas are
verified. Cold descriptions remain a controlled qualification. Exact
document access, exports, mirrors and replay must support hydration or
fail closed before host scheduling can use the projection.

## Authorized ticket detail reads

The Worker can hydrate ordinary `GET /nodes/{id}` and the exact
`?access=foreground` variant. It authorizes the node and loads its cold
reference before touching the archive binding. It releases project order
during a bounded R2 read, then reloads deployment and local authority and
checks credential expiry and reference equality in the reply transaction.
The object is authenticated against the project ID, task ID, node
revision, key version and original digest. The existing detail renderer
receives the recovered original, including its usual dependency
permission checks. Only successful foreground reads with request-bound
proof extend coverage. A changed pointer yields HTTP 409. Missing keys,
missing objects, invalid ciphertext or an absent bucket yield the same
HTTP 503 after authorization is checked again.

The Worker expects `TIXOLOGY_TICKET_ARCHIVE` as a dedicated R2 binding.
The reference selects exactly one version, and the reader looks up
`TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_<version>` and
`TIXOLOGY_ARCHIVE_NAMING_KEY_<version>` separately. Each is a 64-character
lowercase hexadecimal secret. The reader has no active sealing key and
does not write to the bucket. The Worker R2 binding itself retains write
permissions, so deployment must independently enforce bucket retention
and separate the reader from writer credentials where supported. The
secret values cross the Worker JavaScript boundary and must be excluded
from diagnostics and logs.

Native has no archive bucket binding. It returns HTTP 503 for an
authorized cold detail without extending access coverage. The same
response applies to exact-document options such as duplicate inspection
that do not yet hydrate. Hot documents keep existing behavior. Cold
detail reads make one R2 fetch per request and the reader does not cache
decrypted documents. The loopback qualification recorded a median of
12.2 ms across three ordinary reads of the 6,524-byte original, including
request signing. This sample does not measure deployed R2 latency.

Normal hosts still do not schedule eviction. Exact-document consumers,
operator restore, key custody and deployment capability qualification
remain separate prerequisites.


## Signed operator restore

A project administrator can submit a signed `POST /projects/<project>/archive/restore/<task>`
with `operation_id`, the archived `node_version`, and `original_digest` from the
archive record. Use a fresh operation ID for each restore. The Worker verifies
the exact pointer and current authority before R2 and again after recovery.
It commits the exact document, a metadata-only audit receipt, and archive
approval invalidation together. The archive object remains available for
recovery and the restored document can be edited through the usual node API.

The same administrator can retry the exact operation for up to 30 days while
the receipt remains among the latest 4,096 project restores. The response
identifies the task, operation, archived version, digest and restore time.
A changed request or stale pointer returns 409. Missing storage, missing keys
or failed object authentication returns 503 and leaves the cold ticket intact.
The Worker can restore with unattended compaction disabled when the archive
binding and appropriate versioned keys are available. A native host without
archive storage can replay an existing authorized receipt.
