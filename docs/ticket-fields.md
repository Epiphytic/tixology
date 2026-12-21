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
| `human_work` | Optional [shared task estimates](human-workflows/fields.md) for people and agents, visible to all ticket readers. |
| `execution_requirements` | Optional map of required worker capabilities. |
| `secret_references` | Optional list of explicit names and the calculated list of references for this revision. |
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

See [the supervisor walkthrough](supervisor-setup.md) for unrestricted and
constrained task templates and a signed preview of default references.

## Set execution requirements

Add `execution_requirements` to a task document to specify which worker
capabilities the task requires. Use a string for one value. Use a list
of strings for alternatives. The worker must report a matching value
for each key. Comparison is case-sensitive. A missing key does not
match. An empty map or an absent field adds no constraint.

Each map can have up to 32 keys. Each key can have up to 16 distinct
values. Use 1 to 64 ASCII letters, digits, periods, underscores or
hyphens for each key and value. Start each key and value with a letter
or digit.

```sh
tix add "Build the macOS package" --parent release \
  --execution-requirements '{"host.os":"macos","harness":["codex","claude"]}'
tix template task --execution-requirements '{"host.os":"macos"}'
```

When you use `tix add -`, put `execution_requirements` in the input
JSON object. In a phase plan, put it in each applicable task's
`document`. In a proposal, put it in `ticket_fields`. Set the field
to `{}` to clear the requirements in a proposal. A project lint rule
for this field requires a nonempty map.

Use `tix ready --discover-worker-capabilities` to send only `host.os`
and `host.arch`. Use the same option with `blocked`, `why`, `claim` and
`claim-next`. Omit the option for older hosts or to disable discovery.
Use `--worker-capabilities` separately to supply a reviewed label map.

Use `tix worker-capabilities` to print the OS and architecture of the
running Tix binary. For example, a native Apple Silicon build reports
`host.os` as `macos` and `host.arch` as `aarch64`. Use
`--capabilities JSON` to supply public worker labels. Explicit values
for `host.os` and `host.arch` replace the defaults. Specify the harness,
model, sandbox, network access and project-specific capabilities that
the worker can supply.

```sh
tix worker-capabilities --capabilities \
  '{"harness":"codex","llm":"gpt-6","sandbox":"workspace-write","network":"restricted","project.renderer":"metal"}'
```

Use only public labels in worker capability configuration. Keep
credentials, private host identifiers and environment data out of
that configuration.

## Publish the eligibility vocabulary

Run `tix eligibility-policy` to read the project vocabulary and revision.
Add `--rdf` to get the same vocabulary as Turtle in the
response's `turtle` field. Task readers can use both forms.

An administrator can replace the vocabulary with
`tix eligibility-policy FILE`. Use the current revision in
`expected_revision`. Each successful replacement makes a new revision.

```json
{
  "version": 1,
  "expected_revision": 0,
  "fields": {
    "project.renderer": {
      "type": "label",
      "matching": "any",
      "mode": "preference",
      "allowed_values": ["cpu", "metal"]
    }
  }
}
```

The standard fields are `llm`, `harness`, `sandbox`, `network`,
`host.os` and `host.arch`. They accept any valid label by default.
An administrator can supply an allowed-value list for a standard field.
A custom field requires an allowed-value list. Use up to 32 fields
including the standard fields. Use up to 16 allowed values in one field.
Value matching is exact and case-sensitive. An array lists alternatives
for one field. Keep credentials and secret material out of the vocabulary.

A project at revision 0 continues to accept custom labels.
After configuration, new and changed requirements use the current
vocabulary. Existing documents keep their saved requirements.
A phase preview records the vocabulary revision used for its requirements.
Run the preview again after a policy revision changes.

Use `tix eligibility-policy --validate FILE` to check a label map
before you use it. Put the map in `labels` and set `kind` to
`requirements` or `capabilities`. A successful check returns the
revision that it applied. A failed policy read prevents validation.
If the service cannot use a saved policy, the API returns its number
as `current_revision`. A replacement that gives a stale
`expected_revision` also reports `current_revision`. Copy that
number into `expected_revision` in a supported policy file.
Run `tix eligibility-policy FILE` to replace the policy.

A preference helps select a worker. A mandatory condition requires
matching labels from a trusted session attestation and live claim
grants. Discovery, validation and worker-supplied labels do not give
claim authority. An ordinary task can use mandatory fields. Current
managed workflow and detached or legacy claim-review adapters refuse
protected work. Policy activation also refuses a change that would
protect a task already using one of those adapters.

### Attest an ordinary claim session

A trusted launcher makes a new Nostr key for one worker session and
keeps the key in that launch's signing broker. Give the stable worker
key and session key separate ordinary claim grants for the intended
task branch. Keep the stable key as the assignee when a task has an
assignee. The session key signs the claim and its subsequent requests.

Use an independent administrator key to confirm the running host,
model and other labels from sources the administrator controls.
Use public keys and labels in the attestation file. Keep private keys
and credentials in the appropriate signer or credential store.
The administrator must revoke the attestation when the host, model
or execution context changes.

```json
{
  "worker": "<stable worker public key>",
  "branch": "/task/release/",
  "policy_revision": 3,
  "capabilities": {"project.renderer": "metal"},
  "ttl_seconds": 300
}
```

```sh
tix --profile supervisor eligibility-policy
tix --profile supervisor eligibility-policy register-session "$SESSION_PUBLIC_KEY" \
  --worker "$WORKER_PUBLIC_KEY" --branch /task/release/ --policy-revision 3 \
  --capabilities '{"project.renderer":"metal"}' --ttl-seconds 300
tix --profile launch-session session run -- codex
tix --profile supervisor eligibility-policy revoke-session "$SESSION_PUBLIC_KEY"
```

Use the current policy revision. The attestation expires after at most
one hour. A new launch uses a new session key. Use a fresh key after a
policy update. A task edit can keep or narrow a mandatory condition.
A protected generation ends if a policy edit or requirement edit
affects it, either claim grant is removed, or the attestation expires
or is revoked. Restart the protected task with a new claim after that
change. Never retry an exact claim checkpoint with a different key.

## Set logical secret references

Use `tix secrets authoring-policy` to read the current project policy.
The command requires permission to manage secrets at the project root.
To replace the policy, put the current `revision` in `expected_revision`
in a JSON file. An unconfigured project has revision `0`.

```json
{
  "expected_revision": 0,
  "enabled": true,
  "references": {"package-signing": "Sign the build output"},
  "defaults": {"/task/release/": ["package-signing"]}
}
```

Run `tix secrets authoring-policy FILE` to save the policy. Each key in
`defaults` is a task path with a trailing slash. A task uses the names
from all matching paths. Use public names and purposes. Keep secret
values, private recipes and credentials out of this policy and task
documents. The policy describes requirements. Delivery uses its own
permissions and configuration.

```sh
tix template task --path /task/release/pack/
tix add "Sign the package" --parent release --secret-reference package-signing --dry-run
tix secrets authoring-preview FILE
```

For `authoring-preview`, supply a JSON object with `path` for a new task
or `ticket` for an existing task. Put the proposed task fields in
`document`. The command prints the policy revision and the calculated
references. `tix phase preview` shows the references by task local ID.
If the calculated references change, run preview again before you
apply the phase plan.

Set `document.secret_references.explicit` to a list of additional
names. In a proposal, use `ticket_fields.secret_references.explicit`.
This list replaces the previous explicit list. Use an empty list to clear
it. Omit the field to keep the previous explicit names that the current
policy permits. The service calculates `secret_references.effective`.
It stores one entry for each name and its public purpose.

A change to the policy applies to a new task or the next document edit.
The service keeps the saved references for existing revisions.
A document edit removes names that the current policy no longer permits.
A title-only edit keeps the saved references.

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

### Select work for a worker

Ready and claim operations compare task requirements with the public
capability labels supplied for that invocation. A missing label excludes
a task that requires that label. Tasks with no requirements are eligible
for selection. To see the backlog, use `tix list`.

```sh
labels=$(tix worker-capabilities --capabilities '{"harness":"codex","llm":"gpt-6"}')
tix ready --worker-capabilities "$labels"
tix why TICKET --worker-capabilities "$labels"
tix claim-next --worker-capabilities "$labels"
```

Use the same labels with `tix ready --stage build --phase PHASE` and
`tix claim-next --stage build --phase PHASE`. Use
`--eligibility-revision REVISION` with the revision from
`tix eligibility-policy` to check the same vocabulary on later
pages or on a claim. Refresh the vocabulary if its revision changes.
Use public labels only.

Use `--ignore-worker-requirements` for one ready, why, blocked or
claim command that must omit advisory matching. This option cannot
change grants, active leases, holds, dependencies, workflow policy,
provider readiness or secret delivery authority. Revise requirements
that are outside the current vocabulary before you claim the task. Current leases and
identical claim receipts remain available for recovery. A new claim
checks the current task before it acquires a lease.

Explicit selection options require host support for worker selection
version 1. The CLI checks that support before it sends the operation.
Clients that send no selection supply no capability labels. Use
`tix why` to see which keys are missing or do not match on a readable
ticket. If a requirement is outside the current vocabulary, revise
the requirement or update the project vocabulary.

Signed clients use `GET /tasks/worker-selection` to discover the
selection version. Send `worker_selection` as a JSON object in the
claim request body or as a URL-encoded JSON query parameter for ready,
blocked and why. Use `version: 1`, an optional `capabilities` map,
an optional `ignore_preferences` boolean and an optional
`policy_revision`. Keep that object with a coordinated exact claim when
you retry the operation. A dispatch cursor for explicit selection also
requires the same selection and vocabulary revision.
