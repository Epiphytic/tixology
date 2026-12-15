# Ticket fields

Store ticket fields in the task node's JSON `document`. Read that same
document from the node, work revision, or forest export. The task node
keeps its identity and the existing `urn:tixology:vocab:Node` ontology
class when its issue type changes. The forest export stores the fields in
the existing `urn:tixology:vocab:document` RDF JSON literal. The issue
type describes the work.

Use the optional integer `ticket_schema_version` with value `1` to
identify the schema. With no version, the typed reader uses the same
field names for legacy documents. It gives no typed interpretation to
an object with an unsupported version or to a non-object document.
The original JSON remains available in both cases.

| Field | Value |
| --- | --- |
| `issue_type` | One of `bug`, `feature`, `task`, `epic`, `chore`, `investigation`, or `decision`. |
| `acceptance_criteria` | Text or a list of text items. Existing prose is still valid. |
| `reproduction` | Text or a list of reproduction steps. |
| `expected_behavior`, `actual_behavior`, `design` | Text. |
| `required_skills`, `files` | Lists of text items. File entries are path descriptions. |
| `externalReferences` | The existing list of [external reference objects](task-loop.md#what-workers-receive). |
| `external_ref` | A source tracker reference in a legacy record. It is text. |
| `discovery` | Text or a list of findings. |
| `defer_until`, `due_date` | A calendar date in `YYYY-MM-DD` or an RFC 3339 timestamp with an explicit offset. |
| `duplicate_of`, `supersedes`, `superseded_by` | Text that identifies another ticket. |
| `resolution` | Text that records the outcome. |

The [domain reader](../crates/domain/src/ticket_fields.rs) distinguishes
missing fields from present values that have the wrong type. An explicit
JSON null is a present value. The reader preserves the distinction
between a text value and a list. It does not convert numeric dates, split
text into lists, change capitalization, or normalize the stored JSON. Unknown
fields stay in the document. Native writes, work revisions, and imported
Beads records use their existing document storage paths. The existing
source-specific import rules still apply.

Dates, relation fields, and resolution are descriptive in this schema.
The fields do not add dependency edges, validate other ticket IDs, change
queue eligibility, or change completion. Use the current operations for
those effects.

## Propose an edit

Send a `ticket_edit` or `follow_up` proposal with the optional
`ticket_fields` object. It contains one or more fields from the table and
can set `ticket_schema_version` to `1`. Existing title and description
inputs continue to work. The proposal rejects unknown field names,
malformed proposed values, and typed edits to a document with an
unsupported version. It checks external references with the same rules
as native document writes.

For a ticket edit, existing proposal scope and base-version checks
apply. Approval writes only the keys in `ticket_fields` and any title or
description change. The proposal's `before.ticket_fields` contains the
existing values of the keys in the patch. An absent key is omitted.
An existing null value is recorded as null. A follow-up applies the
fields to the new task. A proposal with no `ticket_fields` keeps its
existing representation.

## Verification

The Rust domain tests cover the typed reader. The proposal and import
tests use the signed fixture against a disposable service host.

```sh
cargo test --locked --manifest-path crates/domain/Cargo.toml --test ticket_fields
```

Run the conformance tests with the disposable native SQLite or local
workerd origin in `TIXOLOGY_TEST_URL`.

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test proposals --test imports typed_ticket
```
