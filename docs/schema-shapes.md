# Schema profile v1

Call `tixology_domain::schema_shapes::compile` with one UTF-8 Turtle document.
See the [company](../qa/fixtures/schemas/company.ttl) and
[research](../qa/fixtures/schemas/research.ttl) examples.
Compilation checks the schema itself. This API does not activate a schema or
change data imports.

## Vocabulary and rules

Declare a class IRI with `a rdfs:Class` and a property IRI with `a rdf:Property`.
Each declaration can have zero or more literal `rdfs:label` values.
Use one type for each subject.

Include at least one `sh:NodeShape` with one `sh:targetClass` and one or
more `sh:property` links. A node shape can have an IRI or a blank node ID.
The target must be a class in this document. The rules for a class all apply
together. Extra data predicates are allowed.

Each property link must point to a separate blank node. Give that node one
`sh:path` IRI. A path can use an external vocabulary without a local declaration.
Add each of these constraints at most once.

- Use `sh:minCount` and `sh:maxCount` with `xsd:integer` terms in the range
  0 through 4294967295. The default minimum is zero. The maximum, if present,
  must be at least the minimum.
- Use `sh:datatype` with a datatype IRI.
- Use `sh:nodeKind` with `sh:IRI`, `sh:Literal`, `sh:BlankNode`, `sh:BlankNodeOrIRI`,
  `sh:BlankNodeOrLiteral` or `sh:IRIOrLiteral`.
- Use `sh:in` with an RDF list of IRIs or literals. Each list cell must be a
  distinct blank node with one `rdf:first` and one `rdf:rest`. End with `rdf:nil`.
  An empty list permits no values.

The compiler rejects all other constructs, including imports, executable
constraints, compound paths and unreferenced triples. It returns 400 for an
invalid document and 413 for a processing limit. Input and expanded triples
each have a 256 KiB limit. The parser accepts up to 2048 triples before
deduplication and 256 distinct blank nodes. It never fetches a remote graph.

## Digest

Use `Schema::digest()` for the lowercase SHA-256 of the compiled model.
The input to SHA-256 is the ASCII string `tixology-schema-v1`, a zero byte,
the JSON byte count as an unsigned 64-bit big-endian integer and the compact
UTF-8 JSON from the Rust serializer.

The model has three ordered fields, `classes`, `properties` and `rules`.
Keys are sorted IRI strings. The first two maps store sorted sets of labels.
The last maps target classes to sorted sets of rules. Rule fields in order
are `path`, `min`, `max`, `datatype`, `kind` and `values`. Rules sort by that
tuple. Missing optional fields are null and sort first. Node kinds use the
local name. Labels and allowed values use RDF term syntax. Sets omit
duplicates. Shape identifiers, blank node labels, prefix names, triple order
and enumeration order do not affect the digest. The digest identifies this
normalized model. It does not test general logical equivalence.

## Project registry

Send signed JSON POST requests under `/projects/{project}`. The 64 KiB host
limit includes all JSON syntax and escaping. A larger request returns 413,
even if the Turtle text fits the 256 KiB compiler limit.

- `/schemas/authority` takes `scope`, `principal` and boolean `enabled`.
  A tree root can grant or remove schema management for that scope and
  its descendants. Each principal and scope pair has one entry.
  Enabling it again replaces the issuer root, which must remain live.
  Any qualifying tree root can remove the entry. Entries at other scopes
  remain in effect.
- `/schemas/publish` takes `scope`, `name`, `version` and `turtle`.
  Require READ and either a tree root or schema management at the scope.
  WRITE alone cannot publish. The reply contains the first three fields
  and `digest`. An equal digest under the same key returns the same receipt.
  A different digest under that key returns 409.
- `/schemas/read` takes `scope`, `name`, `version` and `branch`. Specify the
  exact publication scope, either the branch itself or an ancestor.
  Require READ at both paths. The reply adds the original `turtle` to the
  receipt. An authorized lookup of a missing version returns 404.

Use a specification or history path with a trailing slash for each scope
and branch. Names and versions take 1 to 64 case-sensitive ASCII letters,
digits, dots, underscores or hyphens. The registry does not activate rules.

Migration 94 preserves existing imports. Hosts supporting only migration
93 refuse the upgraded database. Use an updated host after migration.

## Evaluate one subject

Call `Schema::check_subject(subject, terms)` with all outgoing assertions
for one subject in **one source revision**. Keep blank node identifiers
local to that revision. Pass a slice of `(String, String)` pairs. Use the
stored `rdf_assertions` format.

- Give the subject as an IRI in angle brackets or a blank node identifier.
- Give each predicate as a raw IRI, for example `urn:research:evidence`.
- Give each object as an indexed RDF term, for example `<urn:file>`,
  `_:b`, `"text"` or `"text"@en`. The subject and objects must round-trip
  through the oxrdf term parser and formatter. Invalid rows return 400.

Only explicit `rdf:type` assertions with an IRI object select target classes.
No matching class yields an empty result. For each selected class, apply
all its rules to distinct values on each path. Allow extra predicates.
Datatype compares the literal's datatype IRI. Enumeration compares the
full RDF term, including its language or datatype.

The call returns findings in class IRI order, then in the rule order used
by the digest. Each finding identifies the subject, class and path.
A `min` or `max` failure has no term. For each value in indexed term order,
report each failed constraint with that term, in `datatype`, `kind`, `enum`
order. Separate rules can report the same failure.

Each call accepts up to 1024 pairs and 262144 UTF-8 bytes before removing
duplicates. Count the subject once and every predicate and object.
Allow 8192 evaluation units. Charge one per applicable rule and one per
distinct value it checks. Allow 64 findings and 262144 bytes across their
text fields before JSON encoding. Exceeding a limit returns 413 without
partial findings. The evaluator has no storage or activation side effects.

## Preview a branch

Send a signed JSON POST to `/schemas/preview` under the project. Include
the exact schema `scope`, `name`, `version`, the target `branch`, a new
`id` and integer `step` zero. Use 1 to 64 ASCII letters, digits or hyphens
for the ID. The schema scope must equal the branch or an ancestor.
Each call requires schema management at the branch and READ at the schema
scope, branch and covered destinations.

The reply contains the ID, schema `digest`, next `step`, `done`, `complete`
and cumulative `subjects` and `findings` counts. Send the same fields with
the next step until done. Retry only the latest request for its receipt.
Each identity can hold 16 previews. They expire 15 minutes after creation.
Use a fresh ID after expiry or a 409 stale response.

Each request checks a digest of the schema binding and current source heads
under the branch, including revision IDs and index readiness. Changes in
sibling branches do not affect the preview. A missing or unready index
returns a terminal incomplete result. Only `complete: true` confirms that
all sources were checked. Check the finding count separately.

One step processes one revision at a time, up to 64 whole subjects, 1024
assertions and 262144 input bytes. Each source must satisfy its own rules.
The preview accepts up to 128 source heads. A subject that exceeds its
limits, excess heads or a full preview queue returns 413. This operation
does not activate rules. Hosts through migration 94 refuse schema 95.

## Activate a branch schema

Send a signed POST to `/schemas/activate` with the preview's `scope`,
`name`, `version`, `branch` and its ID in `preview`. Add a new request
`id` using the preview ID format. Set `expected_generation` to the current
local generation, zero before the first activation. Choose `mode` explicitly.
Both `warn` and `enforce` require a complete, current and unexpired preview
by the same actor. Only `warn` permits findings. Activation records the
policy. To apply either mode to writes, add `"writes":true`. Otherwise
the pin only records the policy. An omitted or false
flag preserves the old request hash and receipt. Rollback restores the
flag from the selected generation. Hosts through migration 99 refuse
databases at version 100 so they cannot enforce a warning pin.

Each successful write appends one immutable generation and returns the
branch, generation, schema key, digest and mode. Repeating the request as
the same actor returns that receipt even after preview expiry. The actor
still needs current management and read access. A changed request under
the same ID, generation conflict or stale preview returns 409.

Preview excludes sources under descendant pins before counting source
heads. Up to 128 descendant pins and their generations enter the snapshot.
Migration 96 preserves valid previews without overrides. Older hosts
refuse the upgraded database.

Send a signed POST to `/schemas/effective` with `branch`. The reply's
`pin` is the nearest local or inherited activation. With READ at the
requested branch, an absent or unreadable pin returns null.

## Restore a pin or resume inheritance

Managers send signed POSTs with `branch`, `id` and
`expected_generation`. Activation rules apply. Preview on the
destination branch.

- `/schemas/rollback` takes `preview` and an earlier local
  `source_generation`. It returns a new pin with the original mode.
- `/schemas/clear` requires an active local pin. Supply `preview` for
  the nearest inherited pin. Omit it if no ancestor has a pin. An
  unreadable ancestor gives the same 409 as a missing preview. This
  lets a manager infer that a pin exists. Success returns only
  `generation` and `kind` (`clear`).

Managers can POST a signed `branch` to `/schemas/history`. Each call
scans up to 64 local generations in descending order. The `entries`
omit unreadable pins. Gaps are possible. Pass a non-null `next` as
`before` to continue even after an empty page.

## Check an inline candidate

Send a signed POST to `/imports/validate`. Supply only `destination`
and `content`. Use a specification or history path with a trailing slash.
The caller needs READ at that path. The 64 KiB request limit includes
the JSON syntax and escaping.

```json
{"destination":"/spec/inbox/","content":"<urn:x> a <urn:research:Claim> ."}
```

The server parses the Turtle candidate and looks up the nearest branch
pin. An absent or unreadable pin returns
`{"pin":null,"applied":false,"findings":[]}`. This means no schema was
applied. The server does not try another ancestor.

For a readable pin, the server verifies the compiled digest. A mismatch
returns 409. The 200 reply includes `pin`, `applied: true`, `findings`
and `would_reject`. Only an `enforce` pin with findings sets
`would_reject` to true. The evaluator uses only explicit types and
properties in the candidate. A citation in another graph cannot satisfy
a requirement. The evaluator never fetches the cited passage.

The parser limits above apply. Each subject can have 1024 distinct
assertions. The graph can use 8192 rule and value checks and produce
64 findings. The JSON report can use 256 KiB. Exceeding a limit returns
413. The evaluator orders subjects by RDF term text and numbers blank
nodes from `_:b0` in parser encounter order. Use these labels only within
one report.

This operation makes no project changes. It checks schema rules only.
An import still checks write permission, term visibility and ownership.


## Warn on inline imports

With `"mode":"warn"` and `"writes":true`, a changed inline Turtle import
can include `"warnings":{"complete":true,"count":1}` beside the usual
counts. The count covers findings in the candidate source alone. Use
`/imports/validate` for details. A validation limit or stale schema digest
returns `"warnings":{"complete":false}` without a count. The import still
requires ordinary permissions, valid RDF and a policy allowing the change.

The warning is only in that response. A skipped import, a clean candidate
or a writer without read access to the pin receives only the usual counts.
A warning pin allows staged writes and proposal approvals to proceed under
their ordinary rules. Those paths do not report warnings.

## Enforce RDF writes

Set `writes` only after you check the impact of the activation. For a
changed inline import or an ontology edit approval, the server reads the
nearest current pin inside the write transaction. A nearer record-only
pin overrides enforcement on an ancestor. A writer cannot bypass a pin
by losing read access to its schema.

The server checks each candidate graph separately with the dry run
evaluator. A schema violation returns 422 and leaves all edits unapplied.
The proposal stays pending. Writers who can read the pin can use
`/imports/validate` for details. Other writers receive a generic rejection.
An unchanged import that the selected policy skips needs no new validation.

For staged publication, each advance checks up to 64 whole subjects,
1,024 assertions and 256 KiB of indexed terms. A larger subject returns
413. The single-stage upload allows 20,480 statements and 65,536 evaluator checks.
Duplicate statements may require one extra advance per part to verify
the index. An unavailable index returns 429.

`validated: true` means the scan finished. Commit returns 422 for a
rejected graph. Repeated advances reuse the verdict for that revision
and pin generation. Commit returns 409 if a new enforcing pin requires
another scan. Advance again before retrying.

A staged proposal can be submitted before a schema is active. If approval
returns 428, an eligible reviewer must send signed `POST /proposals/{id}/advance`
requests with `{}` until `validated` is true, then approve again. Each call
checks one page as above or verifies one pinned part against the manifest
and indexed assertions, including duplicate statements. Progress survives
restart and is released when the proposal leaves pending.

Approval rechecks the current schema and the proposal revision without
rescanning the graph. A changed enforcing pin needs a fresh scan. A rejected
graph or a hidden enforcing pin yields a generic 422 on approval. Both 428
and 422 leave the proposal pending, and rejection requires no scan.

## Schema help in claim context

Starting with schema 101, a new work revision snapshots the nearest active
schema for each selected local specification, rule, decision and project
ontology path. A ticket path alone implies no schema. The server resolves
the nearest pin before checking visibility. Read access must cover the
scope, branch and originating path. The scope contains the branch, which
contains the origin, so checking scope access on each page also protects
both descendants.

The optional `schema` array in active and archived context pages contains
one entry per visible pin and target class with rules. Each entry gives
the activation receipt in `pin`, one representative path in `origin`,
the `class` IRI, the ordered field `rules` and a Turtle `example`. As in
the activation receipt, omitted `writes` means false. Examples use at most
eight required values per rule. The server checks them with the shared
evaluator. If it cannot construct a passing example, it emits `example:
null` and `reason` equal to `no_validated_example`. This does not establish
that a class is unsatisfiable.

Follow the usual context cursor for subsequent pages. A new activation
does not replace an existing snapshot. Earlier revisions without these
rows stay unchanged. If read access is revoked, the affected rows disappear
before pagination. A stale or invalid schema is omitted at snapshot time.
Schema help stops at 16 visible pins, 32 class entries or 256 KiB of
serialized entries, and before any entry over the context page byte
budget. A final `{"truncated":true}` entry marks the omitted suffix and
requires access to the first omitted pin's scope. Claims and edits can
still proceed. Older hosts refuse schema 101 so they cannot read
unrecognized context entries.
