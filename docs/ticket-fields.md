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
| `defer_until`, `due_date` | A calendar date in `YYYY-MM-DD` or an RFC 3339 timestamp with an explicit offset. Use [task deferral](task-loop.md#defer-a-tix) to pause claims. |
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

## Create a draft and check tickets

Use `tix template TYPE` to print a draft ticket document. Copy the
document into the `document` field of a new node. Fill in the blank fields.
Remove `draft` or set it to `false` when the ticket is ready to check.

```sh
tix template bug
tix lint demo-17
tix lint --phase demo-phase
tix lint
```

The default rules require these fields.

| Type | Required fields |
| --- | --- |
| `bug` | `reproduction`, `expected_behavior`, `actual_behavior` |
| `feature` | `acceptance_criteria` |
| `epic` | `success_criteria` |
| `decision` | `rationale` |

Use text or a list of text items for reproduction, acceptance criteria
and success criteria. Use text for expected behavior, actual behavior and
rationale. Blank text and empty lists do not satisfy a rule. The default
rules do not require the expected and actual text to be different.

Lint checks the ticket you specify, including a completed ticket. With
`--phase`, lint checks the members of that readable phase. With no
selector, lint checks all readable tickets. Phase and project checks omit
completed tickets by default. Add `--include-completed` to check them.
Tickets with `"draft": true` are skipped before field checks. Add
`--include-drafts` to check them. Legacy objects without a version use
the same rules as version 1. Untyped objects, other JSON values and
documents with an unsupported version have no type rules.

Lint prints JSON with the number of tickets checked, the number of drafts
skipped and the findings. Findings are in ticket ID and field order. Each
finding gives the ticket ID, the type if valid, the field, a code and a
suggested fix. Lint reads project records and makes no changes to tickets.
A scan uses the current list pages and ticket documents. Each page and
ticket read uses the selected signer's grants.

| Exit code | Result |
| --- | --- |
| `0` | Lint completed with no findings. |
| `1` | Lint could not complete a read or write its output. |
| `2` | A command argument, rules file or client setting is invalid. |
| `4` | Lint completed with findings. |

### Set project rules

Store your project rules in a JSON file. Pass the same file to
`tix template TYPE --rules FILE` and `tix lint --rules FILE`. The
file's `project` must match the project selected for lint. Template can
read the file offline. If you explicitly select a project or set
`TIXOLOGY_PROJECT`, template also checks that project ID.

Each entry in `types` replaces the default rules for that ticket type.
An empty list removes all required fields for that type. Omit a type
to keep its default rules. Each rule specifies the required field, its
format and a suggested fix. Use `text` for a text value. Use
`text_or_items` for text or a list of text items. Field names contain
only lowercase ASCII letters, digits and underscores. Do not use
`draft`, `issue_type` or `ticket_schema_version` as rule fields.

```json
{
  "project": "demo",
  "types": {
    "decision": [
      {
        "field": "rationale",
        "format": "text",
        "fix": "Explain why you made the decision."
      },
      {
        "field": "alternatives",
        "format": "text_or_items",
        "fix": "List the alternatives you considered."
      }
    ]
  }
}
```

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

Run the signed lint fixture with the source-built CLI. The fixture
starts SQLite and local workerd and removes their temporary state.
Use `--profile 120` to check a project with more than one list page.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix
python3 qa/ticket_lint_hosts.py --cli crates/cli/target/debug/tix
```
