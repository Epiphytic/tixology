# Retrieve and verify an RDF neighborhood

A neighborhood starts with an RDF IRI and visits visible local entities in
breadth-first order. Depth zero returns the root's visible statements. Depths one
and two follow the requested predicates in the selected direction. An HTTP IRI
in a statement remains a reference. Tix does not fetch it.

```sh
tix neighborhood urn:example:root --predicate urn:example:related --depth 2
```

The walk uses readable source revisions from one project snapshot. Named
statements are deduplicated across source files. Two identical blank labels in
separate sources identify different resources. Responses give blanks local
labels without exposing source revision identifiers.

Use `--direction incoming` or `--direction both` to include the corresponding
reverse relationships. Repeat `--predicate` to follow more than one relationship.
Use `--page-size` to set the number of entities returned together. If a response
contains a cursor, repeat the query with the same arguments and pass the cursor
with `--cursor`. Changes to permissions are checked on every page. Start the
query again if the snapshot expires or loses data needed for the result.

The final page contains the SHA-256 of the complete visible result. Request a
digest alone or verify a known digest without transferring the statements.

```sh
tix neighborhood urn:example:root --predicate urn:example:related --depth 2 \
  --hash-only --expected-sha256 "$expected_digest"
```

The verifier evaluates the supplied query under the current caller's authority.
The digest covers the authorized logical neighborhood and is independent of the
source layout for named statements. It uses the `tix-rdf-neighborhood-v1`
profile, then the entity count and each breadth-first entity's depth, key and
canonical N-Triples statements. Each count and byte length is a big-endian
unsigned 32-bit integer. Strings use UTF-8.

A retained source can need indexing after an upgrade or a publication that used
archive storage. A result with `complete: false` contains the entities from
qualified sources and carries no digest. Exact-version backfill advances one
bounded unit of work on a readable source.

```sh
tix request POST /imports/rdf-neighborhood/backfill --json - <<'JSON'
{"destination":"/spec/example/","source":"example","version":1}
JSON
```

Repeat only while the state is `pending`. Each pending response advances the
source cursor, completes the assertion index or assigns an adjacency batch.
Stop on `ready` or `unavailable`. A changed source version requires a new
request for the current version.

An `unavailable` response can include a `reason`. For `storage_quota`, retry
after capacity becomes available or use the claim reserve below.
For `source_failed`, check the retained
source for processing or parity errors. For `no_progress`, inspect the source
for unassignable references before trying again. A legacy source outside the
degree limit continues to report `unavailable` without a reason.

### Qualify a specification during a claim

If the ordinary index is full, a worker can request the project reserve by
including its task ID in each exact backfill request. For example, replace
these values with the task and current source version from your intake.

```sh
tix request POST /imports/rdf-neighborhood/backfill --json - <<'JSON'
{"task":"review","destination":"/spec/repository/","source":"specification","version":4}
JSON
```

Each request checks task read and claim access, live lease ownership, source
read access and the exact current version. The reserve applies only to
`/spec/` itself and paths at or below `/spec/project/`, `/spec/repository/`
and `/spec/rules/`. Other destinations and requests without a task use the
ordinary limit. Stop if the request returns `unavailable`.

Ordinary limits are 128 MiB of index charges, 262,144 assertions and 4,096
revisions per project. Eligible backfill can use up to 192 MiB, 294,912
assertions and 4,160 revisions in total. Both checks count all revisions.
Retained and pinned data consumes capacity until collected. Above the ordinary
limits, background indexing waits, ordinary staged uploads use archive storage
and proposals requiring index space fail with HTTP 429.

### Traversal limits

The API uses `POST /imports/rdf-neighborhood` and returns an explicit limit
error when a visible traversal exceeds 256 entities, 4,096 statements or 512
KiB of canonical statement bytes. It advances at most 32 visible partitions at
a time and permits 256 visible partitions per entity. A partition is tied to
one source revision and the full set of local references needed to read its
statements. Publication reserves up to 4,096 assertions per direction and entity
in each partition.

New staged publications reject a partition above the per-entity degree limit
before activation. The separate 20,480-statement single-stage publication limit also
applies. A concentrated incoming term, such as a class used by more than 4,096
assertions in one visibility partition, can require independent source
bindings. Existing committed bytes remain readable through the export routes.
An authorized expected-version replacement within the limit can make an
over-limit legacy source available to the neighborhood API.

## Find, follow and explain assertions

Use `tix rdf-find` with an absolute IRI or literal text. Text matching ignores
ASCII letter case. A matching literal returns its named subject. An IRI
matches a named subject or object. Each result identifies its destination,
source and version.

```sh
tix rdf-find 'approval memo'
tix rdf-follow urn:example:decision --predicate urn:example:cites
tix rdf-explain urn:example:decision urn:example:status '"Approved"' \
  --citation-predicate urn:example:cites
```

Use `--direction incoming` to follow statements that have the IRI as their
object. The default direction is outgoing. Omit `--predicate` to include all
predicates. The result includes the RDF subject, predicate and object of each
statement. The subject and object use N-Triples terms. The predicate uses an
IRI without angle brackets. The `target` field gives the linked IRI without
angle brackets. It gives the object for outgoing links and the subject for
incoming links. A literal or blank-node target has a null `target` field.
Query text, each IRI argument and the explain object can use up to 4,096
UTF-8 bytes each.

Explain accepts a named subject and an IRI predicate. Supply the object as an
N-Triples IRI or literal. Explain returns one assertion row for each readable
source that asserts the statement. Citation rows share its subject and exact
source version. Supply up to 16 `--citation-predicate` arguments to select
the predicates that link the subject to evidence. The defaults are
`http://www.w3.org/ns/prov#wasDerivedFrom` and
`urn:tixology:repo:evidence`. Use a citation row's `target` with `rdf-follow`
to read statements about the evidence in any readable source. Tix makes no
requests to citation targets.

Find, follow and explain each return `items`, `cursor`, `complete` and
`truncated`. Use `--page-size` to set the page size from 1 to 64. If a
response includes a cursor, repeat the same query with `--cursor`. Restart
the query if the cursor expires or a source replacement or access change
changes the result. A continuation uses the initial source set and checks
current access. The server limits each result to 256 visible rows and
128 KiB of row data, including a per-row allowance. A result that exceeds
a limit sets `truncated` to true. A result with `complete` set to false
has readable sources that still need neighborhood index qualification.

The signed API uses `POST /imports/rdf-retrieval/find`,
`POST /imports/rdf-retrieval/follow` and
`POST /imports/rdf-retrieval/explain`.
