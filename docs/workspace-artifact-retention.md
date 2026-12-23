# Workspace artifact retention and collection

The project retention API reports a projected deadline and the known reasons
an artifact must remain protected. Published artifacts cannot become eligible
through this preview. Their reference inventory requires verification across
projects, conversations, and ontology links. Until that verification is
available, reports have `eligible_at: null` and include
`unverified_inventory`. Older catalog objects also carry a legacy inventory
hold. The existing cleanup worker can still reclaim unfinished uploads.

All routes are under `/projects/{project}`.

| Request | Result or input |
| --- | --- |
| `GET /artifact-retention` | Project defaults for catalog readers |
| `PUT /artifact-retention` | Project administrators set both `finished_days` and `unused_months` |
| `GET /artifact-retention/{id}` | Dry run for a readable artifact |
| `PUT /artifact-retention/{id}` | A catalog writer who owns the object or administers the project sets nullable `finished_days`, nullable `unused_months`, and `pinned` |
| `POST /artifact-retention/{id}/use` | An authorized catalog writer signs an explicit use with JSON body `{}` |

A null override inherits its project default. The allowed windows are 1–365
days and 1–36 months. Reports use the latest of the applicable deadlines.

- Seven days by default after the last known local ticket completes or
  resolves. Reopened tickets block eligibility. The ticket link stays in place
  until it is detached, and a source hold remains effective after completion.
- Three calendar months by default after the last explicitly recorded use.
  The initial use clock starts at the catalog record’s creation time. Month arithmetic preserves UTC
  time of day and clamps to the last day of the target month.
- The existing build-evidence minimum, including applicable evidence pins.

Timestamps are Unix seconds from the server clock. A day is 86,400 seconds.
Terminal events recorded at microsecond precision round up to the next second.
Catalog inspection, download, dry runs, scans, and policy edits leave the use
clock alone. Source reports include references to sanitized previews and
transcripts. Derivative reports signal inherited protection without exposing
the source’s policy, use clock, or references. Derivatives cannot set separate
overrides or usage clocks. CI-log aliases retain their existing deadline rules.
A URL record stores a reference. The retention preview makes no external
requests.

Verify the signed preview and existing archive behaviors on isolated hosts.

```sh
uv run --script qa/workspace_artifacts.py
uv run --script qa/workspace_artifacts.py --workerd
cargo test --locked --manifest-path crates/domain/Cargo.toml --lib workspace_retention::tests
```

A local run issued 30 signed dry-run reads against one artifact after its ticket
was detached. Native SQLite took 1,079 ms, and local workerd took 267 ms
with the local storage-probe build. The build-evidence source-hold regression
processed a signed 65-chunk, 326,611-byte CI receipt. It verified that releasing
the final hold after the evidence deadline left the published file and its
chunk records intact. That fixture took 26.61 seconds on native SQLite and
26.71 seconds on local workerd for the restart and deadline phase, including
deliberate waits.

```sh
TIX_CI_BUILD_EVIDENCE=1 TIX_CI_SOURCE_HOLDS=1 uv run --script qa/ticket_ci_receipts.py --sqlite
TIX_CI_BUILD_EVIDENCE=1 TIX_CI_SOURCE_HOLDS=1 uv run --script qa/ticket_ci_receipts.py
uv run --script qa/workspace_media.py
uv run --script qa/workspace_media.py --workerd
```

## Project reference observations

A signed project preview can consult known destination projects through
private host dispatch. It combines the latest observed terminal time and
coarse protection flags across the source family. Responses omit destination
identities and link records. Remote deadline contributions round upward to
a UTC day boundary. Pending preparations and active links to non-task nodes
remain protected. A scan covers up to 128 family members and 16
known destination projects. Unavailable or ambiguous observations leave
inventory unverified. A legacy chat reservation can share the literal name
`conversations` with a project, so a project observation never establishes
chat state.

For retention, the database records when it observes a ticket close, including
imports with older source timestamps. Reopen removes that observation. An
archive document rewrite leaves it intact. For tickets already closed when
the observation table is installed, the clock starts at migration time.
Current graph revisions protect their source family until detach or verified
revision retirement.

These project observations are read-only. They do not authorize publication
retirement or certify a complete deployment inventory. The signed remote
fixture exercises the same project operations on both hosts.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/artifact_links.py --host sqlite --profile
PYTHONPATH=crates/native/scripts python3 -B qa/artifact_links.py --host workerd --profile
cargo test --locked --manifest-path crates/domain/Cargo.toml --lib destination_family_tracks_close_reopen_and_graph_retirement
```

Thirty signed remote-reference previews took 3.53 seconds on native SQLite
and 323 milliseconds on local workerd. In the same fixture, 64 attachments
plus the overflow check took 27.65 seconds and 1.31 seconds respectively.

## Administrative audit and notice

A project administrator can sign `POST /artifact-retention/{id}/audit` with
`{}`. The decision is recorded against that signing event. The endpoint
rechecks the source family and independently queries project and deployment
chat inventories. A project named `conversations` is a project destination.
Project proofs match each active source reservation to a confirmed, finished
ticket link using its exact private key and version. Reports expose only
coarse blockers, a projected deadline rounded up to a UTC day boundary, and
notice timestamps.

An eligible audit at or after the policy deadline starts a seven-day notice.
A later audit can report elapsed grace only when the observed protection
revisions and deadline still match. A policy edit cancels project notices.
A source pin, use, publication, evidence change or hold change invalidates
notices for the affected family. Destination and chat changes invalidate the
previous observation even if the reference disappears before the next audit.
An unrelated artifact upload does not reset a notice. This endpoint performs
no deletion. Collection requires a separate signed request and fresh checks.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/artifact_retention_audit.py --host sqlite
PYTHONPATH=crates/native/scripts python3 -B qa/artifact_retention_audit.py --host workerd
```

With one source artifact and no live references, the signed grace recheck took
179 milliseconds on native SQLite and 58 milliseconds on local workerd. The
same fixture exercised a confirmed ticket link to a project literally named
`conversations`, replay rejection, and notice invalidation. A destination
preparation made before any source reservation is an intent and may lack a
source-side inventory entry. It cannot become a link without reserving the
source. Collection locks the source before repeating these checks.
A released receipt cannot stand in for a live reservation.

A derivative audit reports a null projected deadline because its policy belongs
to the source family. Audit the source artifact to inspect that family's
deadline. If an ontology revision has retired but its attachment still holds
the source, explicitly detach the link to release the hold. Revision absence
alone does not supply the exact link proof required by the audit.


## Collection

After the signed audit reports elapsed grace, a project administrator can
sign `POST /artifact-retention/{id}/collect` with a new operation ID under
`operation` (32 lowercase hexadecimal characters). A matching completed
retirement request returns the same retirement result. Keep this ID with the source project and artifact ID.
If the response is lost, sign a fresh request with the same operation ID.
A current administrator can reconcile an expired, uncommitted attempt.
After confirming cancellation or expiry, start a new attempt with a new ID.
If the original ID was lost in a crash, a fresh eligible collection reconciles
up to 16 abandoned attempts for that source before sealing it again.
A larger backlog can require additional attempts.

The source locks the exact family before scanning. Destination project
reference changes are fenced through the shorter source lock. Deployment
chat attachment publication is sealed for the same family, including
read-only references. Collection compares two complete observations and
requires the current notice fingerprint, original family, live administrator
authority, and current eligibility in the source transaction. If source
retirement succeeds, the chat seal remains to stop delayed publication.
A confirmed abort can remove its own seal. If the outcome is ambiguous,
retry the same operation to reconcile it safely. The collection response
reports logical retirement, while storage cleanup and quota release follow
durable proof processing. URL records never cause requests to external hosts.

A project administrator can sign `POST /projects/{project}/artifact-retention/{id}/recover`
with `{}` to clear expired collection seals for that source when the old
operation ID is unavailable. This works while a pin or recent use protects the
source. Each request examines up to 16 abandoned operations. Sign another
request if `more` is true or retry any failures. The response reports counts
only. Active collection locks and committed retirements are left in place.
Repeated failures can prevent later operations from being selected. If the
same batch keeps failing, investigate the underlying storage or chat error
before retrying.

To verify cleanup, use a disposable two-chunk upload. The first fixture
advances the notice clock offline and checks that collection alone starts
cleanup. The second injects a bad storage key and simulates a lost
acknowledgement across restarts. Keep the original archive configuration
available until cleanup completes. Missing key versions can delay quota
release.

```sh
uv run --script qa/workspace_collection_cleanup.py
uv run --script qa/workspace_collection_cleanup.py --workerd
uv run --script qa/workspace_retirement_reaper.py
uv run --script qa/workspace_retirement_reaper.py --workerd
```

A signed 1,048,580-byte stream released quota in 0.868 seconds on SQLite
and 1.244 seconds on local workerd without a subsequent write. Cleanup
takes up to eight storage keys per batch. In a simulated queue with 256
failing keys, a healthy family received the next batch one second later.

## Verify source retirement across restarts

Migration 0160 adds a temporary family lock and a durable record of the
archive keys that need cleanup. Only a source can retire a family. While
locked, access to that object returns 409. Once retired, it returns 404.
A ticket listing skips the affected attachment and keeps unrelated entries
visible. Quota remains charged until storage acknowledges every key,
including keys from earlier write attempts.

Run the signed fixture on disposable storage. It stages the lock and
retirement directly between restarts to test these states independently
of the collection endpoint.

```sh
uv run --script qa/workspace_retirement.py
uv run --script qa/workspace_retirement.py --workerd
```

Two concurrent identical 1 MiB uploads returned the same catalog entry on
each host. For a separate 24-byte chunk, the two restarts and 11 requests
per state took 1.51 seconds on SQLite and 5.33 seconds on local workerd.
