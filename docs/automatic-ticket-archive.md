# Automatic ticket archive design

The project Durable Object owns archive policy, work progress, and audit
records in its SQLite database. An installation with no policy stays
disabled. This change uses disposable SQLite and local workerd resources.
Live enablement requires a separate operational decision.

## Policy and timer

Use one policy per project with a canonical task subtree, an eight-hour
default inactivity threshold, a one-minute default timer, and a default
limit of 16 scanned tickets. Bounds are 1 second to 365 days of inactivity,
1 second to 24 hours between wakes, and 1 to 64 scanned tickets. Require
verified project administrator authority for configuration, dry run and
pause or resume. Require independent approval from a different verified
principal for unattended execution. Bind approval to the project, exact
policy generation, both principals and an expiry of at most 30 days.
Recheck supporting authority and current generation before any swap.
Configuration and restore clear approval and pause. Approval revocation
also advances the generation. Audit principal IDs, generation and actions without logging payloads.
Keep batch counts in the latest scheduled report.

Preview and scheduling share an indexed, bounded scan in canonical path
and stable ID order, within the approved subtree. The preview reports the
next batch’s counts and exclusions without moving
the cursor. After each pass, clear the cursor so temporarily ineligible
tickets can be reconsidered. The project alarm uses the minimum of the
archive, existing project, watch and mirror deadlines. Each wake handles
at most one archive batch. A disabled, expired or paused policy supplies
no archive deadline. Add the deadline to existing rearm paths and test
that overdue wakes and alarm retries remain bounded.

## Completion, access and retention

Require both `nodes.task_open = 0` and a known `task_state.completed_at`.
Archive only when time is strictly past the later of completion and
access coverage plus the policy threshold. Normalize stored completion
seconds and host time explicitly. Review existing rows before allowing a
never-read classification. A missing or ambiguous historical timestamp
excludes the ticket until a conservative baseline or reliable timestamp
can be established.

An authorized detail read with the exact signed query
`GET /nodes/{id}?access=foreground` qualifies. The CLI adds it for terminal
output or when the caller passes `tix read ID --record-access`. Plain GETs,
redirected CLI output without the flag, dashboards, list and search
summaries, dependency traversal, export, delivery and scheduled scans do
not qualify. Nostr and DPoP proofs authenticate this query. Bearer and workload
identity requests receive the usual detail without recording access.
Older hosts serve the same detail and ignore the opt-in. Persist one minute of conservative coverage before
returning a payload when prior coverage has elapsed. Reuse a valid
coverage interval without a write. Reopen and completion transitions use
the existing domain transaction and invalidate any in-flight source
snapshot. Compaction rechecks the current access coverage, open state,
completion, node version, payload fingerprint, and policy approval.

Use current authorization and domain checks, including active
`task_leases` and claim state, unresolved `task_detached_review*` rows,
`task_workflow_pins`, applicable RDF pins, and replay receipts. Add an
explicit archive hold keyed by task ID and restrict it to the authorized
operator. Map every retention check to its lookup and status before
enabling any swap. If a source or state cannot be interpreted, exclude
that ticket. Never treat an absent mapping as proof of eligibility.

## Payload and storage phases

Keep project metadata, permissions, ancestry, dependencies, and audit
history in their existing tables. Use a sidecar keyed by node ID and
revision for the versioned object pointer, digest and key version.
Do not write a pointer into `nodes.document`. That column drives FTS,
knowledge search, task claim eligibility and other triggers. First add
a payload accessor and inventory direct readers, including export, mirror,
federation and the replay path. Before eviction, define the hot projection
and dependencies for each document-derived index. Qualify the migration
and an atomic swap against a real Durable Object SQLite snapshot with
all triggers. Until the trigger and projection tests pass, the scheduler
may preview and report but must not evict hot payloads.

Snapshot candidate IDs, revisions and digests under the existing project
ordering boundary. Release SQLite and the ordering guard before R2 work.
Encrypt with authenticated encryption from an established library.
Use a distinct opaque object name bound to project, ID, revision, content
digest and key version. Use conditional create, verify by authenticated
readback, and reuse an existing object only after verification. The
archive binding is dedicated to archive data, with retention controls
and no overwrite or deletion capability in the scheduler. It is separate
from Terraform state. Unsupported bindings, keys or envelope versions
disable compaction.

Reenter the ordering boundary and use a short synchronous SQLite
transaction, without R2 I/O, to recheck source state and apply verified
swaps. Savepoint-isolate row failures and commit manifest, cursor and
successful swaps together. On interruption, existing objects can be
reverified and reused. A read fetches cold bytes only after existing
authorization, then rechecks current authorization and the pointer
before returning. Restore authenticates the archived revision, preserves
the current authorization and graph metadata, revokes unattended
approval, and writes hot payload and audit evidence atomically. Retain
objects during rollback.

## Recovery and qualification

Keep versioned encryption and naming keys in archive-specific server key
custody outside SQLite and R2. The manifest stores only key IDs and
authenticated evidence. The recovery operator needs access to a SQLite
snapshot and separately backed-up keys. Maintain decryption access to old
keys until applicable retention and restore checks complete. Exercise
wrong-key, missing-object, stale-revision, interrupted restore and
successful recovery with disposable keys before enabling live operations.

First implement and verify policy validation, dry run, durable cursor and
bounded alarm integration through the actual SQLite and local workerd
hosts. Test time boundaries and denied access before implementation.
Verification for subsequent compaction includes real schema trigger and
index effects, concurrent foreground read and reopen, policy revocation
mid-stage, interrupted batch retry, authenticated local R2 recovery, and
write and storage measurements with workload sizes. The R2 adapter and
key recovery, domain retention and access mapping, and trigger-safe
payload representation can proceed in parallel with disjoint ownership.

## First implementation phase

Store all policy durations, expiry, cursor deadlines and completion inputs
as integer seconds. Use the existing project-administrator authority
decision over verified principal IDs. Compare the actual identity keys of
the configurator and approver. A delegation does not change the verified
principal's identity. Cap approval by the administrator grant and
credential deadlines when present. Record the selected root grants for each
principal and verify those grants and key revocation before each preview
wake. Approval always pauses until a separate resume. Preview wakes use no
payload material. Before eviction, revalidate both principals and their
authority chains at compaction against current deployment projection.

The archive policy migration is owned by the policy phase. Configuration,
approval, revocation and resume each use the host's existing serialized
write transaction. Configuration resets approval, pause and cursor in the
same operation that advances the generation. Invalid policy settings
disable scheduling. A partial completed-task path index supports a
scope-bounded keyset scan. Canonical paths are unique, making a path
cursor sufficient. The scan reads at most one lookahead row after the
configured limit and reads no document bytes. A final short page clears
the cursor. The next pass cannot start before the policy interval.

The native maintenance timer and the Durable Object alarm use the same
archive deadline and batch logic. Clamp the worker alarm deadline to
the next second, run one due batch, and rearm from the committed next
deadline. An overdue callback cannot loop through missed intervals.
Migration 136 stores access coverage under the current policy generation.
Reconfiguration or revocation makes old coverage unknown. Completed
tickets without coverage in this generation remain excluded. A first
qualifying read establishes a conservative baseline through one minute
from server time. Unknown completion remains excluded even after a read.
Native SQLite takes its writer lock before reading details that request
coverage. Both hosts record the coverage in the same transaction as the
successful read and perform no per-read replay insertion. Previews retain
explicit holds, residual leases, unresolved detached work, detached
receipts, workflow and lifecycle evidence and mapped RDF claim pins.
The report labels remaining candidates `candidates_pending_replay_check`.
A final swap must verify payload readers and replay dependencies, including
transition and attempt receipts, claim history, finding capture, phase plan
receipts and handoff responses. Missing replay evidence blocks eviction. The cold pointer must
preserve the logical node version and the FTS, agent context, knowledge
search, duplicate signals and claims derived from the hot projection.

## Operator interface

The project-scoped endpoints are `GET /archive/policy`,
`PUT /archive/policy`, `GET /archive/preview`,
`PUT /archive/holds/{id}`, and `POST /archive/{approve,pause,resume,revoke}`. Send `scope` when
configuring and optionally `inactivity_seconds`, `interval_seconds`
and `batch_size`. Approval requires the generation returned by
configuration and an absolute Unix-seconds `expires_at`. Pause, resume
and revoke use an empty JSON object. Set or release a scoped hold with
`{"held": true}` or `{"held": false}`. Previews report candidates pending replay checks and
exclusions, including unknown access, recent access and retention. A scheduled preview stores its report, cursor checkpoint
and next deadline separately in the same transaction.

The focused domain tests use 512 SQLite task rows, including 65 closed
paths. They assert the completed-path index plan, the 64-row limit,
continuation across wakes, exact eight-hour exclusion, unknown timestamp
exclusion and approval expiry. The signed integration harness checks
permission denial, independent approval, read-only preview, revocation
and an independent timer wake on native SQLite and local workerd. Run
`qa/ticket_archive_policy.py` with `PYTHONPATH=crates/native/scripts`,
using either `--native` or `--worker`. The harness builds the fixture signer
and local host as needed. Use `--signer PATH` and `--native PATH` to
select existing test binaries.

## Unattended compaction approval

Migration 0141 adds a separate signed policy for payload eviction.
The existing archive configuration and approval still govern previews.
The compaction policy is absent by default and starts paused whenever
configured or approved.

The signed project API supports these operations.

- `PUT /archive/compaction` accepts `expected_revision` (zero for the
  first configuration), `preview_generation`, and a `settings` object.
  Set `max_batch_items`, `max_batch_bytes`, `max_daily_items` and
  `max_daily_bytes`. Optional `baseline_unread` defaults to false.
- `POST /archive/compaction/approve` accepts the exact `revision`,
  `expires_at` in Unix seconds, and `acknowledge_eviction: true`.
  The independent approver and configurator each require live,
  delegable project roots on tasks, specs and history. Deployment
  operator access without stored roots can administer previews and
  can pause or revoke compaction, but cannot enable it. The approval
  advances the compaction revision. It expires within 30 days or sooner
  if preview approval or either credential expires. Every reservation and commit
  rechecks grant validity, revocation and credential deadlines.
- `POST /archive/compaction/{resume,pause,revoke}` accepts
  `{"revision": current_revision}`. Resume requires live approval
  and its own signed action. Pause and revoke discard pending
  reservations while keeping the daily charges. Revocation also
  clears approval and advances the revision.
- `GET /archive/compaction` reports the revision, settings, pause
  state, approval expiry, wake time and last batch counts. This describes
  policy state. It does not attest that the runtime is configured.

If approved, the unread baseline starts 60 seconds after the separate
approval. The inactivity interval starts at the latest of that baseline,
completion and any available coverage. The added minute conservatively
covers reads coalesced shortly before approval. Reads under the current
policy generation use recorded coverage. An unknown completion time or
untrusted coverage remains ineligible. Preview reconfiguration and
operator restore invalidate unattended approval through the bound
preview generation. With baseline off, missing current-generation
coverage remains ineligible.

A reservation scans one indexed keyset page, charges the UTC-day count
and plaintext bytes, and advances the scan cursor in the same transaction.
Maximum limits are four objects and 2 MiB per reservation, and 64 objects
and 32 MiB per UTC day. Empty scans are at least 60 seconds apart. A batch
with uploads is valid for 120 seconds, and another reservation cannot replace it during that
window. Expired or superseded reservations cannot commit. A transient upload
failure leaves the hot ticket intact. The next scan cycle reconsiders
it, subject to the limits. Reconfiguration does not reset daily usage.
The pending journal keeps only locator metadata, never document bytes.

The host evaluates its separate runtime capability before reserving a
batch and again before committing a candidate. Require the explicit host
compaction switch, the qualified dedicated bucket and active key version,
current deployment authorization, and qualified consumers. A disabled
capability affects eviction only. Existing cold reads and operator
recovery must keep working. Enter the serialized project transaction to
reserve, release it while performing bounded authenticated R2 writes,
then enter a fresh serialized transaction to commit each verified
candidate. Upload failures or authority errors must not pass a locator to
the commit primitive. The domain does not enable any live host.

## Worker runtime

Cloudflare Workers qualify for unattended compaction only when all of
these settings are present in that deployment.

- `TIXOLOGY_ARCHIVE_COMPACTION` is exactly `1`.
- `TIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION` is a positive canonical decimal
  version from 1 through 4294967295.
- `TIXOLOGY_TICKET_ARCHIVE` binds a dedicated private R2 bucket. Exclude
  archive objects from lifecycle expiration and restrict update and
  delete access to the archive operation's designated operators.
- `TIXOLOGY_ARCHIVE_ENCRYPTION_KEY_<version>` and
  `TIXOLOGY_ARCHIVE_NAMING_KEY_<version>` are the two independent
  32-byte secrets for that version, each encoded as 64 lowercase hex
  characters.
- `TIXOLOGY_COLD_ROOT` configures the deployment authority. The Worker
  can obtain and apply a complete authority snapshot for the project.

Enable the signed policy and independent approval described above before
resuming any project. Deployment settings alone confer no project
approval. Pause all affected projects through signed policy before
removing the gate or rotating the write version. Keep older key pairs
available for existing cold tickets and retain separate encrypted
backups. The read path uses the version in each ticket's stored locator.

The first eligible project wake reserves up to four tickets. The Worker
gives each conditional upload and authenticated readback a combined
10-second deadline. It performs these operations without the serialized
project lock. The Worker then checks fresh deployment authority and
commits each verified locator in a separate transaction. The transaction
rechecks the signed approval and the ticket's current eligibility before
changing its hot document. A timeout, failure, revocation, reopen or
conflicting foreground access leaves that candidate's document in the
project. Uploaded objects may be left without a locator. A future
reservation can reuse an identical authenticated object. The original
reservation's charge still counts against its UTC-day quota. Preview
continues to run independently.

The local Worker qualification uses disposable authorization, SQLite
state and Miniflare R2. Run it from the repository root.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/ticket_archive_worker.py
```

The qualification covers the default-off gate, exact-document reads
after confirmed R2 readback, corrupted pre-existing objects, simulated
upload timeouts, and access and authority changes during the upload
window.

### Failure handling

A failed upload consumes its reservation's original quota. The last
batch report counts provider failures, quarantines, skipped candidates
and local errors. `authorized` reflects the current signed policy. The
Worker deployment gate, key and bucket also have to qualify.
`breaker_until` reports the UTC second before which the project will
defer further reservations following infrastructure failures. A renewed
approval or changed deployment may still be needed.

An authenticated readback that detects an integrity failure quarantines
that ticket revision and write-key version immediately. Missing objects,
storage errors and timeouts back off after the first two failures and
quarantine after the third. The failed ticket remains hot. A new ticket
revision or active write-key version can receive a fresh attempt. A
later successful swap removes the ticket's previous failure record. An
entire batch of provider or local upload errors backs off from two
minutes up to one hour. A successful verified swap clears the project backoff.

An interrupted Worker can leave unacknowledged reservations. These
remain charged against that day's quota and cannot be mistaken for a
provider failure or an approved swap. The scheduler resumes after the
reservation expires.

## Measuring local archive costs

Run from the checkout root with a Python SQLite build that includes
`dbstat`. The profile uses disposable project keys, local workerd and
Miniflare R2. Its temporary entry module counts SQL cursor writes in
the fixture project. The deployed Worker has no measurement endpoint.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/test_ticket_archive_cost.py
PYTHONPATH=crates/native/scripts python3 -B qa/ticket_archive_cost.py
```

One local run with four eligible tickets, a four-item daily and batch
limit and a 65,536-byte daily and batch allowance gave these results.

| Measurement | Result |
| --- | ---: |
| Eligible / archived / excluded / failed | 4 / 4 / 0 / 0 |
| Daily plaintext charge | 34,084 bytes |
| Hot JSON before / after | 34,084 / 800 bytes |
| Encrypted object bytes | 4 × 8,562 bytes |
| Locator table payload growth | 884 bytes |
| Project rows written from resume through four detail checks | 45 |
| Rows written by the four swap statements including trigger work | 32 of 45 |
| Access rows written by first / repeated signed foreground read | 1 / 0 |

The batch measurement includes the signed resume, polling, concurrent
preview and ordinary detail checks. Timing can change that total. Cursor
counts group changes under the initiating statement. The snapshot spans
both foreground reads as well. Each `tree_deltas` array reports the
change in allocated bytes, payload bytes and unused bytes in that order.
The nodes and knowledge search document trees each released 32,768
bytes of pages. The free list grew by 16 pages. The search FTS data
and index payloads grew by 2,346 and 24 bytes respectively. SQLite can
reuse freed pages while the file stays the same size. These local
measurements exclude deployment authority storage and R2 metadata.
Use production telemetry for billing.

For exclusion and fault cases run `qa/ticket_archive_worker.py` with
the same Python path. The mixed batch archived one of four tickets.
A foreground conflict, corrupt object and timeout left three hot.
Revoking deployment authority during uploads left all four hot. Both
runs retained the full 34,084-byte reservation against the daily limit.
