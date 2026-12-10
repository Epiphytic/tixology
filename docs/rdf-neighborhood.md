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

Repeat while its state is `pending`. A changed source version requires a new
request for the current version. A legacy source outside the adjacency limits
reports `unavailable`.

The API uses `POST /imports/rdf-neighborhood` and returns an explicit limit
error when a visible traversal exceeds 256 entities, 4,096 statements or 512
KiB of canonical statement bytes. It advances at most 32 visible partitions at
a time and permits 256 visible partitions per entity. A partition is tied to
one source revision and the full set of local references needed to read its
statements. Publication reserves up to 4,096 assertions per direction and entity
in each partition.

New staged publications reject a partition above the per-entity degree limit
before activation. The existing 8,192-statement publication limit still
applies. A concentrated incoming term, such as a class used by more than 4,096
assertions in one visibility partition, can require independent source
bindings. Existing committed bytes remain readable through the export routes.
An authorized expected-version replacement within the limit can make an
over-limit legacy source available to the neighborhood API.
