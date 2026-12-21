# Disposable cold archive qualification

This Unix-only Rust test crate exercises a cold archive design against a
private temporary SQLite database with either a local directory or an
isolated workerd R2 bucket. It contains no production entry point,
R2 endpoint, credential configuration, or object delete operation.

The dry run requires an operator role supplied by the fixture harness.
It reads one SQLite snapshot and reports candidates, ciphertext bytes,
expected object writes, verification reads, hot row updates and aggregate
exclusion counts. The estimate also includes raw hot payload bytes replaced,
restore reads and hot updates, and the corresponding restore cost. An all-zero
tariff is marked unpriced. Raw payload bytes do not estimate database file
shrinkage. The first applicable reason counts once per row.
The classifier retains open work, active revisions, records inside the
eight-hour inactivity interval, active claims, holds, unresolved reviews, live replay
receipts, pinned payloads and records with uncertain eligibility. Tariffs
are explicit synthetic inputs. Estimates exclude provider rounding,
minimum storage duration, egress, retries, database index writes and
trigger effects. They are not Cloudflare prices or billing measurements.

## Scheduling and access

The fixture's `tick` accepts wakes from a server timer and uses a controlled
SQLite clock. An operator configures a slash-terminated ID prefix,
inactivity of 1 ms through 365 days, a run interval of 1 second through
24 hours, and 1 through 64 scanned IDs per wake. Defaults are eight hours,
one minute and 16 IDs. Configuration starts paused and invalidates prior
approval. An independent approver authorizes the current policy generation
for up to 30 days and can revoke it. The operator resumes an approved
policy or pauses it. The preview is read-only and covers the next batch.

Scheduled eligibility requires a completed ticket and strictly more
elapsed time than the threshold after both completion and the end of
recorded access coverage. A successful authorized payload read, hot or
cold, qualifies. Summaries, searches, background scans, and internal archive
verification do not qualify. The first qualifying read past the stored
coverage boundary durably extends coverage by five minutes before
returning the payload. Reads through that boundary reuse the recorded
coverage. A subsequent wake can archive up to five minutes later than
the actual inactivity boundary before accounting for scheduling delay.
Unknown completion or access timestamps exclude the ticket.

The scheduler scans scope in ID order and persists its cursor and next
wake together with hot swaps and recovery evidence. A complete pass
returns the cursor to the start. A skipped or failed object can be
reconsidered on the next pass. An interrupted SQLite transaction leaves
the cursor and hot data available for retry, while already-staged objects
are reused only after authenticated readback. Each successful batch
manifest covers only its committed swaps.

## Recovery and verification

Each object is encrypted using ring AES-256-GCM with a fresh random
nonce. Its associated data binds the versioned format and opaque object
name. The name is derived with a separate HMAC key from the record ID,
revision and plaintext digest. Nothing stores key material in the
manifest or database. The manifest and its authentication tag persist in
private SQLite and identify the fixture, approved plan, source revision, opaque
object and content digest. The recovery test drops the fixture handles and
reopens with separately supplied disposable keys and the persisted manifest ID.
The test requires the SQLite metadata and manifest to survive. It does not
reconstruct the database from ciphertext alone. Production must
establish recoverable key custody and rotation through the existing
[scoped secrets contract](../../docs/scoped-secrets.md) before archiving.

Staging creates objects conditionally and authenticates exact readback.
A partial stage can resume without rewriting existing objects. The manual path requires independent approval of the exact dry-run plan
before SQLite can replace payloads with cold pointers. The scheduled path
rechecks its policy generation, approval deadline and paused state while
holding the SQLite writer. The approval expires at its stated
boundary and is consumed in the compaction transaction. Restore invalidates
preexisting approvals so a prior approval cannot compact restored data.
Compaction rechecks eligibility, revision,
metadata and authenticated object bytes inside the compaction boundary.
Searchable titles, dependency IDs, permissions, signed evidence and
references remain in the hot metadata. Reader summaries omit the access
list and private eligibility flags. The approval role cannot read,
inspect summaries, or search. A restored payload uses the current
record's access policy and does not replace that policy with archive data.

Missing, transplanted, tampered and wrong-key objects leave the hot state
unchanged. An invalid manifest blocks staging and approval while retaining
its original bytes for investigation. Restore reserves the SQLite writer
before inspecting rows. An injected SQLite write abort proves that a partial restore
rolls back. Restoring the same plan again is idempotent. The fixture
retains cold objects during restore and rollback. It does not automate
deleting live rows or retiring production archive objects.

Before any live deployment, qualify the deployed R2 binding,
production timer and identity authorization, key recovery, D1 transaction limits,
graph/RDF pin coverage, and recovery from a production-shaped snapshot.
Require verified restoration and explicit approval before a separate
operator authorizes any live compaction. Keep deployed data untouched
while those checks are outstanding.

## Reproduction and measurements

Select the absolute package-directory path of a local Miniflare
5.20261129.0-beta installation. The adapter uses Node.js 22, a loopback
listener, local-only R2, and fixture-owned storage. The development
registry, Cloudflare request metadata lookup, and telemetry are disabled.

```sh
export TIX_ARCHIVE_MINIFLARE=/absolute/path/to/node_modules/miniflare
CARGO_NET_OFFLINE=true cargo test --locked --manifest-path qa/r2-archive/Cargo.toml \
  -- --include-ignored --nocapture
CARGO_NET_OFFLINE=true cargo clippy --locked --manifest-path qa/r2-archive/Cargo.toml \
  --all-targets -- -D warnings
```

On macOS arm64, `profile_max_scheduled_batch_on_both_backends` seeded 65
completed tickets of 4 KiB each. Both backends scanned 64 tickets, archived
63 and excluded one recent read, with zero changes detected or failures.
The next wake archived the 65th ticket. Each first batch stored 259,875
ciphertext bytes for 258,048 plaintext bytes and made 65 SQLite row changes
(63 tickets, one manifest and one policy row). Dry run made zero SQL row
changes and 100 foreground reads of one ticket produced one access update.
The directory access and batch timings were 2.2 ms and 1.02 s. Local
workerd timings were 5.6 ms and 1.22 s.

SQLite allocated 348,160 bytes after seeding, 352,256 after access, and
352,256 after compaction on each backend. The corresponding freelist
bytes were 0, 4,096, and 229,376. This includes three primary-key
autoindexes and zero steady-state triggers. Access and payload updates
preserve indexed keys. The new manifest adds a primary-key entry.
The injected abort triggers run only in rollback tests. SQLite row
changes measure logical writes, and allocation includes free pages.
These local measurements exclude journal I/O, provider billing, and
production D1 index and trigger costs.

The existing manual round-trip profile archived 256 records of 4 KiB,
storing 1,056,000 encrypted bytes for 1,048,576 plaintext bytes. Dry run,
stage, compaction and restore took 12.8 ms, 2.54 s, 27.4 ms and 20.5 ms.
Stage includes per-object directory durability syncs.
