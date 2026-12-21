# Disposable cold archive qualification

This Unix-only Rust test crate exercises a cold archive design against a
private temporary SQLite database and a local directory that models R2
conditional create and readback. It contains no production entry point,
R2 endpoint, credential configuration, or object delete operation.

The dry run requires an operator role supplied by the fixture harness.
It reads one SQLite snapshot and reports candidates, ciphertext bytes,
expected object writes, verification reads, hot row updates and aggregate
exclusion counts. The estimate also includes raw hot payload bytes replaced,
restore reads and hot updates, and the corresponding restore cost. An all-zero
tariff is marked unpriced. Raw payload bytes do not estimate database file
shrinkage. The first applicable reason counts once per row.
The classifier retains open work, active revisions, records inside the
30-day grace period, active claims, holds, unresolved reviews, live replay
receipts, pinned payloads and records with uncertain eligibility. Tariffs
are explicit synthetic inputs. Estimates exclude provider rounding,
minimum storage duration, egress, retries, database index writes and
trigger effects. They are not Cloudflare prices or billing measurements.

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
A partial stage can resume without rewriting existing objects. The fixture
requires an independent approval of the exact dry-run plan before SQLite
can replace payloads with cold pointers. The approval expires at its stated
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

Before any live deployment, qualify the real R2 conditional write adapter,
server authorization and revocation, key recovery, D1 transaction limits,
graph/RDF pin coverage, and recovery from a production-shaped snapshot.
Require verified restoration and explicit approval before a separate
operator authorizes any live compaction. Keep deployed data untouched
while those checks are outstanding.

```sh
CARGO_NET_OFFLINE=true cargo test --locked --manifest-path qa/r2-archive/Cargo.toml
CARGO_NET_OFFLINE=true cargo clippy --locked --manifest-path qa/r2-archive/Cargo.toml --all-targets -- -D warnings
CARGO_NET_OFFLINE=true cargo test --locked --manifest-path qa/r2-archive/Cargo.toml \
  profile_256_archive_round_trips -- --ignored --nocapture
```

The network-disabled macOS arm64 fixture run archived 256 records of 4 KiB
each. It staged 1,056,000 encrypted bytes for 1,048,576 plaintext bytes.
Measured dry run, stage, compaction, and restore took 15 ms, 2.11 s,
29 ms, and 22 ms respectively. Stage includes per-object local durability
syncs. These measurements do not estimate R2 or D1 latency.
