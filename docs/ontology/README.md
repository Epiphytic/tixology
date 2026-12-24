# Project ontology

Use this guide to find the intent, decisions, and evidence for a tix. Run the example commands from the repository root.

| File | What it records |
| --- | --- |
| [Specification](specification.ttl) | The features of the system, the code that implements them, and the tests that verify them. |
| [History](history.ttl) | The changes, pull requests, and decisions that affect each feature. |
| [Vocabulary](vocabulary.ttl) | The types and relations that the two graphs share. |

## Start a tix

Read the project purpose at `urn:tixology:repo:projectPurpose`. At each claim, read the current specifications and decisions that you have permission to see. Use the assignment and rules from the accepted work revision. Use a [context export](#context-exports) to inspect shared interfaces. Use `tix status ID` to check a known related tix. Record your decisions so the next agent can use them.

Git holds the reviewed source files. Agents receive published data through the service. The [repository instructions](../../AGENTS.md) explain how to publish and verify each source. See the [intake assessment](../intent-at-intake.md) for current limits.

## Find child capabilities

Each child points to its parent with `tx:partOf`. Follow `^tx:partOf` from a parent to find all direct children. A query using only `rdfs:seeAlso` misses children whose parent has no separate backlink. To include related resources as well as children, use this query against the specification and its imports.

```sparql
PREFIX tx: <urn:tixology:repo:>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT DISTINCT ?parent ?resource WHERE {
  ?parent (rdfs:seeAlso|^tx:partOf) ?resource .
}
```

## Query decisions

Load each root and its imported modules into an RDF tool. Read the modules from the same Git revision as the root. The specification root imports files in `docs/ontology/specification/`. The history root imports files in `docs/ontology/history/`. Each import uses the repository file IRI with the `https://github.com/Epiphytic/tixology/blob/main/` prefix.

The publisher reads these paths from Git and includes all triples in the root and the imported modules. A missing module or an import outside the root's module directory prevents publication.

This query lists decisions about delegated authority and the pull request for each decision.

```sparql
PREFIX tx: <urn:tixology:repo:>
PREFIX rdfs: <http://www.w3.org/2000/01/rdf-schema#>
SELECT DISTINCT ?decision ?pr WHERE {
  ?entry a tx:Decision ; rdfs:label ?decision ; tx:affects ?area ; tx:recordedIn ?change .
  ?area tx:partOf* tx:authority .
  ?change tx:url ?pr .
}
ORDER BY ?pr ?decision
```

## Context exports

Run `tixology export yaml selection.json` to export context for an agent. Use `jsonld` or `turtle` for linked-data tools. For example, this selection includes one hop from a project specification and two from an agent role:

```json
{"mode":"neighborhood","roots":[{"id":"project","depth":1,"layer":"project"},{"id":"reviewer","depth":2,"layer":"role"}]}
```

Use `{"mode":"forest"}` for all readable nodes or `{"mode":"subtree","id":"parser"}` for one canonical branch. Boundary markers identify readable neighbors that fell outside the neighborhood. Retrieve one with `tixology read ID`. The [ontology vocabulary](../../crates/ontology/README.md) describes the fields and relation types.

## Check the capacity of a candidate commit

Use the signed CLI from the enrolled directory. Set `REPO` to the checkout
with the candidate commit. Use the full commit ID.

```sh
tix session run --no-prompt -- uv run --script "$REPO/deploy/cloudflare/publish_ontology.py" \
  --repo "$REPO" --origin "$DEV_ORIGIN" --project "$DEV_PROJECT" --check "$CANDIDATE_SHA"
```

Check `.result.fits` for each row. This command reads the vocabulary and
specification with their imported modules. It measures the complete input
for each replacement. It does not publish either graph. The history graph
uses a separate procedure for shards.

## Publish and read repository history

Use the first 12 characters of the main commit that last changed the history root or one of its imported modules to identify the snapshot. Use the first-parent history of main. For an earlier root without imports, use the last change to the root. For example, use `history-0123456789ab`. Run the signed history reader from the repository root.

```sh
tix session run --no-prompt -- uv run --script deploy/cloudflare/publish_ontology.py \
  --origin "$DEV_ORIGIN" --project "$DEV_PROJECT" \
  --read-history history-0123456789ab > history.ttl
```

The signing identity determines which assertions the service returns. For a direct source, the reader returns those visible assertions. The service can omit restricted assertions without telling the reader. For a manifest snapshot, the reader checks each shard and the reconstructed graph before writing Turtle. If an assertion required by the manifest is hidden or missing, the command exits with an error and emits no Turtle.

Install the reader before running this change’s first post-merge publication. The repository history already exceeds the 8,192-statement limit for a direct v1 history snapshot. Use CLI v0.28.0 or later, which supports offline Turtle preflight and resumable multipart imports. Confirm that the signed service capability for `rdf-stage-v1` is enabled. Have each history consumer read a previous snapshot using its usual signing identity. On a local service with the deployed limits, verify an oversized snapshot and a restricted identity. Then run the [repository publication command](../../AGENTS.md#work-on-the-live-dev-project) at the reviewed main commit. Compare the signed deployment reader’s result with the reviewed graph and verify each consumer’s expected view.

The publisher keeps the direct `history-<12-character-merge-sha>` binding when the complete history graph fits in one signed upload. For a larger snapshot, it stores up to 64 immutable RDF shards under `history-v1-shard-<sha256>` at `/history/repository/`. It verifies each shard before it writes `history-v1-manifest-<12-character-merge-sha>`. The manifest records shard membership, graph size and digests. A direct export of the legacy source name returns no graph for a sharded snapshot. Use the signed history reader for both formats.

After an interrupted publication, run the same command with the same reviewed revision. The publisher checks existing shard contents before it reuses them. If a statement or a connected group of blank nodes exceeds the limits for one shard, publication fails before any shard upload. Keep access to the reader for each published format when you change the publisher version.

### Stable history packing

New sharded history snapshots assign each ground statement or connected blank-node
component to one of 16 deterministic buckets. Unchanged buckets retain their
signed shard names across snapshots, so the publisher can reuse their committed
data. It writes the new immutable manifest after confirming the shards it
references. An existing manifest keeps its original layout. The publisher
checks the signed reconstruction if that layout differs from its current plan.
When bucket packing would exceed the 64-shard ceiling, the publisher uses the
earlier bounded packing algorithm.

The first snapshot using this layout may require more signed imports and
reuse fewer shards from earlier snapshots. Even a history just above the
direct limit can use 16 nonempty buckets. Later small changes can reuse the
unaffected buckets. The layout applies to snapshots that already require
sharding. Direct history, vocabulary and specification keep their existing
publication paths.

The [offline profile](../../qa/rdf_incremental_profile.py) compares logical SQL
row operations on disposable SQLite and local workerd. Build the CLI and run it
from the repository root with the local Git commit to profile.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml
for host in native workerd; do
  PYTHONPATH=qa:crates/native/scripts uv run --offline --with rdflib==7.4.0 \
    python -B qa/rdf_incremental_profile.py "$host" --revision e22f80c1 \
    --cli crates/cli/target/debug/tix
done
```

The profile records SQL operations by stage, CLI input bytes submitted for actual
imports, and elapsed seconds including local host startup and signed verification.
These local measurements track RDF work independently of runtime bookkeeping
and Cloudflare billing.

Example results for the 4,350,831-byte history closure at `e22f80c1`.
Each cell shows legacy packing followed by stable packing. The one-statement
change includes an interruption before the manifest and recovery of the same
publication.

| Host | History operation | RDF row operations | Signed imports | Seconds |
| --- | --- | ---: | ---: | ---: |
| Native SQLite | Full publish | 86,537 → 86,733 | 5 → 17 | 33.884 → 33.798 |
| Native SQLite | Unchanged retry | 0 → 0 | 0 → 0 | 12.133 → 10.817 |
| Native SQLite | One-statement change | 21,738 → 5,710 | 2 → 2 | 31.741 → 26.098 |
| Local workerd | Full publish | 86,523 → 86,721 | 5 → 17 | 17.699 → 18.300 |
| Local workerd | Unchanged retry | 0 → 0 | 0 → 0 | 10.560 → 9.539 |
| Local workerd | One-statement change | 21,735 → 5,710 | 2 → 2 | 22.391 → 19.688 |

The one-statement change submitted 1,042,809 bytes with legacy packing and
294,766 bytes with stable packing on both hosts. The vocabulary and
specification runs measure their existing full-source replacement costs.

### Recover a pending history snapshot

If main moved after an interrupted history publication, use the full commit SHA from the pending publication. Fetch main from origin into a complete clone. Run the recovery command in the signing session for that publication.

```sh
git fetch origin main
tix session run --no-prompt -- uv run --script deploy/cloudflare/publish_ontology.py \
  --origin "$DEV_ORIGIN" --project "$DEV_PROJECT" --backfill-history "$MERGE_SHA"
```

The commit must be earlier than the advertised `origin/main` tip on its first-parent history. The command reads only the history graph from the selected commit. It reuses the same immutable source and operation as the original publication. It checks the advertised tip before each upload and before it reports success. If main moves again, fetch main and repeat the recovery with the same SHA. Use `--revision` for a full publication at the current tip.

## Import Turtle and Beads files

Configure the CLI origin, project and signing credentials for your repository. Choose a stable source name for each collection and reuse it when uploading revisions to the same destination.

```sh
tixology import turtle /spec/example/ guide guide.ttl
tixology import beads /task/release/ tracker .beads/issues.jsonl
tixology import beads /task/release/ tracker .beads/issues.jsonl --sync
tixology import turtle /spec/example/ guide new.ttl --policy trust_import
tixology import turtle /spec/example/ guide guide.ttl --base https://example.org/guide/
echo '{"mode":"import","destination":"/spec/example/","source":"guide"}' | tixology export turtle -
```

Beads accepts an issue, an array of issues, or one issue per line. Use `-` as the filename for standard input. Omitted issues stay in place. For included issues, omitting `dependencies` preserves source-managed dependencies and `[]` clears them. A committed batch returns counts named `created`, `updated`, and `skipped`.

| CLI policy | Behavior when content differs |
| --- | --- |
| `conflict_on_change` | Reject the batch. This is the ordinary import default. |
| `trust_import` | Apply the incoming record. |
| `trust_tixology` | Keep the existing record. Create missing records. |
| `last_updated` | Keep the later record. Reject differing content if a clock is missing or tied. This is the Beads `--sync` default. |

An explicit `--policy` overrides the sync default. Beads supplies its own `updated_at`. For Turtle, supply the graph revision with `--updated-at 2026-12-03T12:00:00Z` to participate in clock comparisons. Relative Turtle IRIs require an in-document base or an absolute `--base` IRI. With `--base`, the CLI sends resolved statements. The 64 KiB request limit includes JSON escaping and any expansion from resolving IRIs. Give each Turtle file its own source name to replace and export its assertions independently.

A Turtle file that exceeds the single-request limit can use signed staged
publication on a supporting service. The expanded service accepts up to 5 MiB of emitted
N-Triples, 20,480 statements, and 128 parts. Individual parts fit in 48 KiB.
Check the signed service capabilities before uploading. Older hosts may
still advertise 2.5 MiB / 10,240 statements / 64 parts, or 2 MiB / 8,192 statements.
The v1 history publisher keeps the 2 MiB and 8,192-statement ceilings even on newer
hosts so a retry reproduces the same immutable shard identities.
The repository tests count distinct statements in the specification and
vocabulary separately. Each must fit within 20,480 statements. The count
alone cannot predict the encoded size or part count. Check the actual
upload manifest and the destination's signed limits before publishing.
If the specification graph approaches 20,480 statements, shard mutable topic
modules into separate `specification-<topic>` sources under `/spec/repository/`
while keeping stable capability IRIs across modules.
Staging needs read and write access to a specification destination or read and
append access to a history destination. A source revision becomes visible
when all parts validate and an atomic commit succeeds against the expected
source version. The default policy still rejects a changed existing source.
To replace a specification intentionally, use `--policy trust_import`.
Publish changed history under a fresh source name.

The service skips an equivalent RDF graph and keeps its source version.
Different statement orders, duplicate statements, and different blank-node
labels can describe the same RDF graph. The service compares up to 256 blank
nodes per graph. The comparison can use up to 65,536 weighted search steps.
Long RDF terms use more steps. If the comparison needs more steps than the
limit, the service returns HTTP 413 with `RDF graph exceeds processing limits`.
The active source version and its assertions stay in effect.

Retry the same input and options to resume upload or recover an active commit
receipt for seven days. A retry without an operation ID checks the current
source version and restarts a superseded upload. If an explicit
`--operation ID` has been superseded, use a fresh ID after checking the
current source. The old staging status can still report the historical receipt. A project admits up to eight unfinished stages, with at most
two per signing identity. To free a slot before expiry, the original signer
can cancel an unfinished stage with
`tix request POST /imports/rdf-stage/STAGE_ID/abort`.

A claimed tix includes a versioned source reference for staged specification
graphs. The ordinary Turtle export reads the current source. To read a
particular version, sign `POST /imports/rdf-stage/read` with the destination,
source, version, and zero-based part number. Follow `next_part` to the last
part. Both reads filter assertions using the reader's current grants.
Active source revisions and retained task-revision pins keep their parts.
A superseded version with no retained pin stays available for at least 30 days,
after which a new stage may collect it.

Imported owner and path fields remain source data. Tixology derives native tix IDs and paths from the project, destination, source and issue ID. Only Beads `blocks` relationships affect scheduling. A `closed` issue requires `closed_at`. Other source statuses remain in the document and map to an open native tix. An active lease prevents content changes. Under `/history/`, append a new revision as a new Turtle source. An existing history source accepts identical replays and policy skips.

When Tixology has already completed an imported tix, a later closed Beads record can update its fields and preserve its own `closed_at` in the source document. The native completion time remains the time recorded by Tixology. An import that would reopen that native completion returns a conflict.

## Batch Dev publication

Use one trusted coordinator clone and the command in [AGENTS.md](../../AGENTS.md).
The local Git common directory holds the last verified receipt and a writer
lock. All linked worktrees of that clone share them. Do not place that
directory on an untrusted filesystem or enable a second publisher.

Use `tick` after each merge and in the hourly coordinator check. The first
tick verifies or publishes the current main graphs. Later ticks collect
first-parent Turtle changes since the verified revision. A release notes
commit closes the phase. Flush immediately at that boundary, on an explicit
`flush`, after an interrupted attempt or when the oldest change reaches
`--max-age` seconds (1 through 86400, default 86400). With hourly checks
a healthy publisher starts within 25 hours. A stopped coordinator, stale
clone, unavailable signing session or failed publish can exceed this bound.
Alert on nonzero exit, a missing hourly check or an overdue status. The
command does not install a scheduler.

Use `status` with the same options for the verified main SHA in `active`,
the source IDs and graph digests in `sources`, pending commits in `pending`
and the oldest age in `age_seconds`. This reports the coordinator receipt.
It does not query Dev for out-of-band edits. Use `flush` to verify again.
The publisher uses signed checksums for history, vocabulary and specification.
The sources can change separately. If an attempt stops or main moves,
`active` is null until all checks pass. Do not describe the old receipt as
the current remote state. Fetch main and retry. If a reviewed graph must
be rolled back, merge its revert through review and flush the new main.

Intermediate history remains in Git. Use the history backfill procedure
above for an earlier commit that needs an immutable Dev source. The
source name still uses the merge that last changed the history graph.
For eight changing merges in a single phase, the coordinator test sends
one publication instead of eight. At the observed estimate of 295,000
row writes per full import, that is 295,000 versus 2,360,000 estimated
writes. This comparison assumes equal import sizes. It excludes readback,
backfills and savings from incremental reuse.

The status command checks the advertised remote main and needs Git network
access. During a publication, status and tick can report `busy` without
starting another writer. A competing explicit flush fails. Check again
after the writer exits. On a rewritten main or damaged receipt, first stop
all writers, review the new tip and preserve the coordinator receipt from
the Git common directory for investigation. Move the old receipt aside
only after an operator has verified the replacement history. Run `flush`
and check all three signed results before resuming periodic checks.
