# Agent knowledge phase

AK01 fixes the contract before a change to a host. Use the examples in
`qa/fixtures/execution-brief-v1.json`. They contain synthetic data only.

## Current interfaces

The claim and claim-next operations give a lease and a pinned context.
The intake route can refresh the first page. Linked intake has a selection
and a cursor. Keep live data separate from pinned rules. See
`crates/cli/src/agent.rs` and `integrations/agent-turn/scripts/intake.py`.
The supervised worker gets selectors. Other hosts can receive a snapshot.
A Stop checkpoint describes a commit. A detached handoff identifies a role
transition. A comment reports an observation. None of these changes a rule.
The default search covers specifications and optional history. See
`docs/search.md`. Keep that default.

## Structured requirements in the execution brief

Ordinary and exact claims include `payload.requirements` when they
negotiate `execution-brief-v1`. A managed worker or reviewer with an
active role lease receives the same index in its verified execution
brief. The index describes the effective revision. A pending revision
stays in `pending_changes` until the active worker acknowledges it.
A resumed brief keeps the existing progress and handoff data.

`assignment-requirements-v1` uses JSON pointers relative to `payload`.
Use these pointers to read the verified values in place. For example,
`/task/document/acceptance_criteria/0` selects the first acceptance
criterion in the pinned document. The `source` gives the tix ID,
effective revision and recognized ticket schema. The other entries
have these meanings.

| Entry | Source |
| --- | --- |
| `fields` | Applicable typed fields such as issue type, reproduction, behavior, design and due date |
| `criteria` | Nonempty typed acceptance criteria, with legacy criteria as the fallback |
| `skills` | Distinct required skill names in the order they appear |
| `files` | Declared paths that the signed file policy recognizes |
| `references` | The authorized reference records already in the brief |
| `external_references` | Valid nonempty `externalReferences`, with `external_ref` as the fallback |
| `file_policy` | The signed policy requirements and their rule sources |

A version 1 or recognizable legacy document can supply typed
requirements. An unsupported or non-object document keeps its original
form and supplies only the authorized reference and file-policy pointers.
The index omits unavailable references and keeps the first occurrence of
a repeated criterion, skill, file or external reference. An unavailable
required reference still stops the brief. Read the policy before work.
Check any file access through the existing signed path-policy operation.

Clients can use the same execution brief format and digest validation.
The document, reference bodies, workflow artifact and handoff keep their
existing locations. A claim without execution brief negotiation keeps
the legacy response format.

## Integration order and ownership

Start each dependent task after the prerequisite merges and passes its checks.
Reserve migration 0107 for AK02 progress, 0108 for AK04 policy selectors,
0109 for AK03 progress order, 0110 for AK08 memory, 0111 for AK09 memory
lifetime, and 0112 for AK10 search.
Integrate migrations in number order. AK03 uses migration 0109 to record
the turn order at each new handoff. AK07 uses local session state.
Recheck the sequence on main before each merge. Test upgrades
from the preceding version on SQLite and workerd. Keep old clients operational.

1. AK02 saves a versioned handoff in the transition transaction. Use the
   assignment generation and operation ID for replay. Reject a changed revision.
   AK03 reconciles later agent reports and reviewer corrections by sequence.
   Keep evidence and distinguish reported results from verified results.
   Ignore heartbeats. Mark conflicting or stale state and unknown fields.
2. AK04 resolves signed rules for the project, phase, task, capability,
   component, file and path pattern before planning. Check named paths.
   Combine equivalent obligations. Stop on conflict or missing permission.
3. AK05 joins AK03 and AK04 in both claim paths. Hash only the authorized
   payload. Use SHA-256 over compact UTF-8 JSON with keys in Unicode scalar
   order. Use JSON escapes for controls, quotes and backslashes. Use lowercase
   hex escapes and short escapes where available. Reject duplicate keys,
   invalid Unicode and numbers outside the safe integer range. Preserve array
   order. Exclude tokens and the digest. Check identity, revision and access
   again on resume. A digest does not grant access.
4. AK06 supplies the complete payload before planning. Verify the digest.
   Transfer large payloads automatically or stop with a recoverable lease.
   AK07 checks unexpected paths before access or mutation. Deliver mandatory
   rules once per session, ID and revision. Restore required data after a
   reset. Permit explicit rereads. Never inject optional memory.
5. AK08 stores scoped evidence separately from policy. AK09 checks lifetime
   before each read. Use 30 days by default. Require explicit authority for
   permanent retention. Support session, ticket, phase, run, time, version
   and revision limits. Prune expired content in bounded batches. Keep audit
   evidence. Reads do not renew a record.
6. AK10 filters access and expiry before ranking, counts and paging. AK11
   follows bounded graph links. AK12 returns answers with evidence in one
   CLI call. AK13 teaches discretionary retrieval in the knowledge skill.
7. AK14 checks delivery and lifecycle invariants in Lean after AK05 and
   AK09. AK15 tests both hosts and isolated agents after AK07, AK13 and
   AK14. AK16 tests installation, upgrade and rollback before a dev trial.

## Acceptance limits

Run `python3 -B qa/test_execution_brief.py`. For token counts, install
tiktoken and run `python3 -B qa/brief_baseline.py`. Use o200k_base.
Count AGENTS.md separately. Compare the supervised prompt plus one combined
local read with the inline snapshot and the proposed brief. Count visible
input and tool results. Exclude provider overhead and reasoning from this
fixture measurement. The frozen worker totals at 741f5c77 are 214 tokens for a fresh
assignment and 442 tokens on resume. Use these limits after a host change.

Require the correct first action for every case. Allow zero additional
assignment reads, zero missed obligations and zero optional notifications.
Allow up to 512 extra input tokens per fixture for provenance and policy
compared with the supervised prompt and its required read. Never shorten
required content to meet a limit. Investigate a regression before rollout.
AK15 measures real calls, tokens, latency and cost per accepted change.

## Save a progress report (AK02)

To save progress without releasing the claim, send a signed POST request
to `/tasks/{id}/detached-review/checkpoint`. Supply the claim token, claim ID,
generation, revision, operation ID and `progress`. Keep lease data private.
For a handoff, include `progress` in the submit, hold or decision request.
The service records progress and the transition in one transaction.

Use the `resume.payload.progress.handoff` example in the fixture. Copy only
`completed`, `remaining`, `next_action`, `failed_attempts`, `blockers`,
`verification` and `state` into the report. Add `expected_sequence`.
Use zero before the first report. Then use the last recorded sequence.
Each verification entry contains a result string and an evidence array.
The service supplies the actor, ticket, revision, generation, operation ID,
sequence and time. The stored record can contain up to 16384 UTF-8 bytes.

After a lost response, repeat the same request with the same operation ID.
If another report won the race, reconcile the current handoff before writing.
Check `context.handoff` on an ordinary claim. Check the top-level `handoff`
on an exact reservation claim or a detached review acquisition.
Compare the reported revision and commit with the assignment and checkout.
Treat each verification result as a report until you check its evidence.

Run `python3 -B qa/agent_knowledge_handoff.py --host native` for SQLite.
Use `--host workerd` for the local Worker. To test an upgrade, supply
`--previous-native PATH` or `--previous-worker-config PATH` from schema 106.

## Read current progress (AK03)

Read `context.progress` on an ordinary claim or resume. Read `progress`
on the first page of the context or intake response. Use the task revision
and the current checkout commit to check whether a handoff applies.

`source` identifies the base report. `next_action_source` identifies the
record for the next action. `work_reports` links each reported item to a
source by field and array index. A comment can report work on a line that
starts with `Completed:`, `Remaining:`, or `Next:`. The service records
each suggestion as reported data. Apply the signed assignment and rules
before you act on a suggestion. Use `latest_comment` if the task has no
applicable handoff. The response supplies the full text of that comment.

`verification` contains reported results and evidence. `review` identifies
a verified review decision and its reviewed commit. A verified decision
confirms the review record and the artifact it covers. Check the evidence
for each reported test result. Read `unknowns` for missing data. Read
`conflicts` for a stale revision, a different commit, or conflicting reports.
Check `pending_revision` for an assignment change.
If a turn supplies a revision, the service uses it to check for stale work.
Other new comments record the active assignment revision at receipt.

New handoffs record the identity of the last turn. The service uses this
identity to order later comments in the same second. For older handoffs,
the service uses the report timestamps. If two timestamps are equal, the
response gives the comment an unknown order. It keeps the text as evidence.
Lease renewals and comments that only report a heartbeat do not supply
work. The response includes up to 20 comments and about 16 KiB of comment
data. Read `/tasks/{id}/turns` for more records when `history_truncated` is
true.

Use the signed SQLite and workerd tests above. To test an upgrade from
schema 108, supply `--previous-progress-native PATH` or
`--previous-progress-worker-config PATH`.

## Get an execution brief (AK05)

Send a signed claim request with `"execution_brief":"execution-brief-v1"`.
Use `POST /tasks/claim-next` or `POST /tasks/{id}/claim`. The second route
also accepts this field with the exact acquisition data. The intake
capabilities response gives the supported format. Omit the field for a
legacy claim. Do not use this field with `linked_intake`.

The claim response contains the lease receipt and an `execution_brief`
object. Keep the lease receipt private. For an active claim, the holder
can send a signed `GET /tasks/{id}/execution-brief`. This route returns
the brief object. Check its task ID, generation and revision against
the claim. Verify its `sha256` against the compact UTF-8 JSON for
`payload`. Sort object keys in Unicode scalar order. Preserve array
order. Use safe JSON integers. Do not include the digest in its input.

The task gives the acknowledged assignment and the live status. Check
`pending_changes` for a proposed revision. The input revisions identify
the pinned assignment, the live task version, the pending assignment
and the signed rule revisions. The brief also gives the reconciled
progress, the source of the next action and the source of each work
report. A handoff summary identifies the saved report. The brief gives
its work, state, blockers and verification in their respective fields.
A reported verification requires an evidence check.

The rule list includes the readable pinned rule documents and the
applicable signed project rules. A rule document gives its pinned and
live versions when available. Check `policy.ready` and resolve each
conflict or missing permission before planning. For legacy task
leases, `workflow` gives the declared ticket steps when present.
These steps have ticket authority. Managed workflow leases use their
own claim and workflow interfaces.

The reference list includes readable task reference edges and the
references in `document.required_references`. Use objects with
`kind` and `id`. Select `node` for a Tix node or `memory` for a
published memory record. The service includes the complete readable
record. It uses the pinned node revision when available and gives the
live version separately. External reference selectors stay in their
source documents. A dependency gives its live status and its recorded
outcome. Optional memory stays available through the memory read route.

A known exact operation returns its current lease and checks the
brief inputs again. Its acquisition handoff excludes checkpoints from
the acquired generation. Read the brief route to include those
checkpoints. A fresh request fails without acquiring a lease if a
required reference is unavailable or the brief exceeds a limit.
The service gives HTTP 413 above 512 KiB of payload data or 256 entries
in the pinned rules, references or dependencies. A failed read leaves an
existing lease available for recovery.

Run `PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_brief.py --host native`
for SQLite. Use `--host workerd` for the local Worker.

## Check new paths during work (AK07)

The execution brief gives `policy.path_check` when the service supports
`path-policy-v1`. Use the reviewed agent-turn plugin with Codex, Claude
Code, or Antigravity for this brief. The plugin checks file operations before they run.
It checks the current claim, assignment revision and signed rules. A
rename checks its source and destination. A symbolic link checks its
name and target. The hook stops the operation if it cannot check a
required permission or read an applicable rule.

For a new obligation, read the rule in the tool response. Run the
acknowledgment command from that response. Then repeat the operation.
The acknowledgment records receipt in the current session. It does
not give permission to use the path. The plugin checks permissions and
the current rule revision again before the repeated operation. The
plugin gives each rule revision once per session until a context reset.
After a clear or compaction, the plugin checks the rules again and
restores applicable obligations.

Use a tool with explicit file paths when the hook cannot determine the
paths of a shell command. The checked tool paths include file tools,
supported shell forms and model tool calls that the host sends to
`PreToolUse`. Common `git status`, `git diff`, `git log`, `ls` and `rg`
commands check read permissions. `cargo build` and `cargo test` check
read and write permissions. Use `git add -- FILE` to stage a named file.
A regular commit with `-m` checks the staged files. Keep the host sandbox
enabled. The plugin checks actual
changes against current policy before it prepares a review handoff or
completion. A required paired file must occur in the same change.

For an explicit read, send signed `POST /tasks/{id}/policy/check`.
Supply `revision`, `generation`, `paths`, `access` and `unknown`.
For a managed role, give its numeric generation and `event_id`.
Supply repository-relative file paths. Use `read`, `edit` or `test`
for `access`. Use `unknown: true` when the list is incomplete.
Use `include_declared_revision_paths: true` to add paths from the
assignment. If `unresolved_paths` is true, provide exact paths before
you act. The service limits the list to 256 paths. The hook does not
search memory.

Run `PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_path_policy.py --host native`
for SQLite. Use `--host workerd` for the local Worker. Run
`python3 -B qa/codex_startup_receipt.py` for the installed Codex hook.

## Save and read memory (AK08)

Send a signed `POST /projects/{project}/memory/{id}` to publish a
`memory-v1` record. Supply `body` and `confidence`. Use `observation` for
a report of an event. Use `hypothesis` for an explanation that needs a
check. Use `verification` for a result with evidence. Supply the evidence
references in the `evidence` array. The service supplies the author,
creation time and expiry time. The ID is unique in the project.

Use `scope` to identify the subjects of the record. The signed request
path selects `scope.project`. You can include these scope fields.

| Field | Value |
| --- | --- |
| `tickets`, `phases` | Tix IDs and phase IDs in the current project |
| `projects` | Related project IDs |
| `capabilities` | Absolute capability IRIs |
| `components`, `tests`, `platforms`, `versions` | Labels |
| `files` | Repository-relative file paths |
| `symbols` | Objects with a repository-relative `file` and a `name` |

Use stable, qualified names for symbols with known locations. Reference a
file alone if the location of the symbol is uncertain. Related project IDs
do not grant access to the record through those projects.

The service checks `read` on each linked tix and phase. A write also
requires `write` on each of those paths. Use project-wide `/task/` grants
when the record has no linked tix or phase. Send a signed
`GET /projects/{project}/memory/{id}` to read a published record. Missing,
expired and inaccessible records return HTTP 404.

A duplicate ID returns HTTP 409 if the signer can read the record.
If the record is inaccessible or expired, a duplicate ID returns HTTP 404.
The service reserves each saved ID after expiry.

Use `POST /projects/{project}/memory/{id}/suggest` with a `suggest` grant
to save a suggestion. The author and authorized reviewers can read it at
`GET /projects/{project}/memory/{id}/suggest`. A reviewer needs `read` and
`approve` on all linked paths. A different signer can approve or reject
the suggestion with `POST /projects/{project}/memory/{id}/suggest/approve`
or `POST /projects/{project}/memory/{id}/suggest/reject`. Approval makes
the record available at the published record URL. The published record
uses the author, confidence and expiry time from the suggestion.

Use `lifetime` to set retention. The default is 30 days from creation.
Use `{"kind":"ttl","seconds":86400}` to set a different interval. The
interval can be from one second to 365 days. Use `{"kind":"permanent"}`
only with project administrator authority. Approval of a permanent
suggestion also requires that authority.
See the next section for other lifetime types and cleanup.

Remove credentials from the record before you send it. The service
redacts common credential forms in the body and evidence. If it finds
these forms in a scope field or ID, it rejects the record. The body limit
is 8192 UTF-8 bytes. The request limit is 16384 bytes. The scope limit is
64 references, with a maximum of 16 tix and phase links in total. The
evidence limit is 32 references. A verification needs at least one
evidence reference after redaction.

Run `python3 -B qa/agent_knowledge_memory.py --host native` for SQLite.
Use `--host workerd` for the local Worker. Set `PYTHONPATH` to
`crates/native/scripts`. To check an upgrade, supply `--previous-native`
or `--previous-worker-config` for the schema before the memory migration.


## Set memory lifetime (AK09)

Set one `lifetime` on a memory record. If you omit it, the service uses the
project TTL of 30 days. Use these values on the existing memory routes.

| Lifetime | Example | When the record expires |
| --- | --- | --- |
| Project TTL | `{"kind":"ttl","seconds":86400}` | At creation plus the interval |
| Absolute time | `{"kind":"absolute","expires_at":1800000000}` | At the given Unix second |
| Session | `{"kind":"session","ticket":"out","generation":"<claim-generation>"}` | When that claim generation ends |
| Ticket | `{"kind":"ticket","ticket":"out"}` | When the ticket closes |
| Phase | `{"kind":"phase","phase":"output"}` | When the phase has verified integration |
| Workflow run | `{"kind":"workflow_run","ticket":"out","enrollment":"<enrollment-event-id>"}` | When that enrollment ends or a later enrollment replaces it |
| Version | `{"kind":"version","track":"cli","version":"v1.0"}` | When a new version becomes active for that track |
| Revision | `{"kind":"revision","ticket":"out","revision":2}` | When the effective ticket revision changes |
| Permanent | `{"kind":"permanent"}` | When an administrator retires or replaces it |

Set an absolute expiry from one second to 365 days after the request time.
This limit applies when you create or renew a record.

Include the ticket or phase in the matching scope array. Use the current
claim generation for a session. Keep the lease token private. Use the
enrollment event ID from the signed workflow record for a workflow run.
A claim heartbeat can extend the same session. A read never extends the
session or the memory lifetime. A ticket can close independently of a
phase. If a ticket or a phase opens again, its expired memory stays hidden.

A project administrator can activate a version with a signed
`POST /projects/{project}/memory-versions/{track}`. Supply `version` and
`expected_version`. Omit `expected_version` for the first version on a
track. Use a version label only once on each track.

For a published record, send a signed request to
`POST /projects/{project}/memory/{id}/{action}`. Supply
`expected_sequence` and optional `evidence` references. Use zero for a
record with no lifecycle sequence. Use the latest sequence in
`lifecycle.sequence` on subsequent changes. A stale sequence returns HTTP
409. A signer needs read and write authority on all scope paths.

- Use `confirm` to confirm the record or resolve a challenge. To renew or
  change retention, include a new `lifetime`. A new TTL starts from the
  time of confirmation. A confirmation without a lifetime keeps the
  current expiry.
- Use `challenge` to mark the record as disputed. A read returns that
  status in `lifecycle.challenged`.
- Use `replace` to publish a successor. Supply a new `replacement_id`
  and a memory draft as `replacement`. Copy the existing scope into the
  draft. The successor becomes visible when the previous record retires.
- Use `retire` to end the record without a successor.

A confirmation, replacement or retirement of a permanent record also
requires project administrator authority. A record that expires or
retires returns HTTP 404 on reads and updates. Its ID cannot be reused.
The service applies visibility before ranking. Evidence references and
audit records remain after cleanup. The project timer removes disposable
body and scope data and removes their entries from the maintenance indexes.

The default cleanup grace period is seven days. A project administrator
can send a signed `POST /projects/{project}/memory-retention` with
`grace_seconds` from zero to 31536000. The grace period starts at the
known expiry time or when maintenance detects the end of a scoped lifetime.
The service starts a new batch after a missed job and continues from the
saved position. The grace period does not give access to expired data.

Run `python3 -B qa/agent_knowledge_memory_lifecycle.py --host native` for
SQLite. Use `--host workerd` for the local Worker. Set `PYTHONPATH` to
`crates/native/scripts`. Supply `--previous-native` or
`--previous-worker-config` for an upgrade from schema 110.

## Search across project records (AK10)

Send a signed `POST /projects/{project}/search` with `"mode":"unified"` and
a `query`. Use `scope.path` for a branch and the memory scope arrays for
applicability. The response contains authorized hits with source IDs and
evidence, a count, and the offset for the next page. The default request
still uses the specification search. See [search](search.md) for the
request, result fields, and index rebuild procedure.

Run `python3 -B qa/agent_knowledge_search.py --host native` for SQLite.
Use `--host workerd` for the local Worker. Set `PYTHONPATH` to
`crates/native/scripts`. Use `--previous-native` or
`--previous-worker-config` to test an upgrade from schema 111.
Use `--profile 60` to measure the signed search time for 120 matches.

## Start work with a verified brief (AK06)

Use the supervised launcher with agent-turn 0.23.0 or later.
For manual acquisition, use `tix claim-next --execution-brief` or
`tix claim TASK_ID --execution-brief`. Use `--turn-binding PATH` for
a bound host. Keep the claim output private. It can contain a lease token.
Use `tix claim-next --capabilities` to check local protocol support.

If the client and service support `execution-brief-v1`, the launcher
checks the project, task, generation, revision and SHA-256 digest before
the host receives the assignment. A resumed host gets a new check.
A managed role also requires the current workflow digest, role, lease
event and an available step. Keep the legacy intake path for older peers.

Read the full task and the applicable rules before planning.
If `policy.ready` is false, resolve the listed problems first.
Check the evidence for reported work. Optional memory stays out of the
startup message.

If a required source is unavailable or the brief exceeds the limit,
correct the source or task before another attempt. Do not repeat a
failed acquisition in a loop. If delivery fails after acquisition,
keep the binding. Check the current lease and resume the same assignment
after the problem is fixed.

## Verify agent knowledge invariants (AK14)

Use the [pinned Lean toolchain](../crates/workflow-lean/README.md#qualify-an-approval-enabled-package).
Set `TIX_WORKFLOW_LEAN` to its absolute `bin/lean` path. Run this check
from the repository root. The Lean CI job runs the same test.

```sh
cargo test --locked --manifest-path crates/workflow-lean/Cargo.toml --test agent_knowledge
```

The test reports the axioms for each theorem in
[`AgentKnowledgeProof.lean`](../crates/workflow-lean/lean/AgentKnowledgeProof.lean).
It permits only the standard Lean axioms on the qualification allowlist.
It checks proofs and vectors with `leanchecker` in a fresh environment.
The compiler and checker must come from the same verified toolchain.

| Contract | Lean input and result |
| --- | --- |
| Assignment and resume | The assignment gives the pinned and pending revisions. An exact acknowledgment can promote the pending revision. Resume returns the pinned revision after checks for current authority, generation, revision, lease time and digest. |
| Policy precedence | The resolved policy gives its ready state and required action. A conflict stops planning. A required action takes precedence over an informational suggestion. |
| Delivery | The ledger uses the session, policy ID and revision as its key. An automatic delivery requires an unseen key for mandatory content. An authorized reread can deliver the same content again. A reset removes only that session's ledger entries. |
| Visibility and ranking | The host supplies the authorization, publication state and current lifetime facts. The search filters the records before ranking, counting and paging. Hidden candidates have no effect on the result. |
| Expiry and retention | The upper time limit is exclusive. A replaced lease generation loses access to its session memory. A read leaves the record and its lifetime unchanged. Collection waits for the grace period and keeps the ID, evidence and audit records. |

Use the [same vectors](../qa/fixtures/agent-knowledge-invariants.tsv) for
the model and signed host checks. The host checks cover the pinned
assignment across acknowledgment, authority after revocation, takeover,
policy conflicts, optional memory exclusion from the brief, the exact
expiry second, the grace period and ID reservation after collection.
They align the model's small time values with the host clock. The
client-side digest check uses the returned bytes. The service checks
current authority on the signed request.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_invariants.py --host native
PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_invariants.py --host workerd
```

AK15 uses the delivery vectors for repeated, explicit and reset actions
in the agent harness and the ranking vectors for the search endpoint.
The proofs operate on resolved host facts and a sequence of atomic
operations. Signed requests and storage tests check the production
authorization, clock, lease, and collection inputs. Harness tests check
delivery state across real context resets.

## Find previous work (AK11)

Send a signed POST to `/projects/{project}/search`. Use this request to find
work on one file.

```json
{
  "mode": "previous_work",
  "selector": {"kind": "file", "value": "crates/domain/src/search.rs"},
  "depth": 4,
  "limit": 20
}
```

| Selector kind | Value |
| --- | --- |
| `file` | Repository-relative file path |
| `component` | Exact component label |
| `capability` | Absolute capability IRI |
| `ticket` | Native Tix ID |
| `phase` | Native phase ID |
| `error_signature` | Exact error signature |
| `symbol` | Exact symbol name, with an optional repository-relative `file` in the selector |

The service follows visible RDF links between files, symbols, capabilities,
changes, decisions, attempts and fixes. It uses the source and local
endpoint grants on each statement. For a native ticket or phase, it checks
the anchor grant before it reads related records. For a memory record, it
checks each linked task and phase grant and the record's lifetime. The
service does not search comment text for a similar symbol or error.

For file queries, the service reads `code:physicalPath`, `tx:file` and
repository paths in GitHub source links. Use `tx:renamedFrom` between file
entities to connect old paths to new paths. For components and errors,
publish `tx:component` and `tx:errorSignature` literals. For tickets and
phases, publish `tx:workItem` and `tx:phase` literals. Use the canonical
local node IRI for a Tix endpoint that requires its own read grant. Use
`code:label` on a `code:Symbol` with a `code:physicalMemberOf` edge to a
file entity. A source can also supply `code:qualifiedName`. The service
matches the qualified name only when the source supplies it. The generated
code graph supplies labels. Use the file to distinguish equal labels.
If more than one readable
symbol matches, the response gives `resolution: "ambiguous"` and a list of
candidates. Each candidate gives one `iri` and its readable `files`.
Use the exact file and symbol label to refine the request.

Each item gives its kind, distance, applicability and evidence. RDF
items give the readable source bindings and versions. A code citation can
give a file, commit and line range. A GitHub line citation requires a
40- or 64-digit commit in the source URL. A moving branch line citation is
omitted. Memory applicability gives the record's stored scope. A direct
scope match has distance zero. For a match through a related subject, the
service uses the shortest discovered distance of at least one. Check the
verification and challenge status before you use the record. A comment is
a report. Its applicability gives the reported task revision when available.

Depth can be from zero to four. The result limit can be from one to 100.
Items sort by shortest distance, kind and ID. The response sets `truncated`
when more readable items match. It sets `complete` to false when the
readable RDF sources have pending or unavailable indexes. If more than
256 active RDF sources are readable, the service skips the RDF graph.
It still checks readable native records and direct memory scope matches.
The response sets `complete` to false and `incomplete_reason` to
`"source_limit"`. The CLI shows an incomplete coverage message, including
when the result is empty.

HTTP 429 means the query exceeded a work limit. Lower the depth or use a
more specific selector. The walk permits up to 256 entities, 1,024
assertion visits and 256 KiB of assertion data. Native record reads also
have work limits.

Run `python3 -B qa/agent_knowledge_previous_work.py --host native` for
SQLite. Use `--host workerd` for local workerd. Set `PYTHONPATH` to
`crates/native/scripts`. Use `--profile 8` to compare eight signed reads
at depths one and four for a capability with 120 related decisions and
to measure direct reads with 257 readable RDF sources. Use `--cli PATH`
to check the CLI with the signed fixture.

## Find knowledge and record evidence (AK12)

Use each command with the selected project and signing identity.

| Command | Result |
| --- | --- |
| `tix knowledge` | Applicable work for the ticket in the current turn binding |
| `tix knowledge --current-phase` | Applicable work for the nearest phase of the bound ticket, when the signer can read that phase |
| `tix knowledge --ticket ID` or `--phase ID` | Applicable work for the named ticket or phase |
| `tix knowledge --file PATH`, `--component LABEL`, `--capability IRI`, or `--error-signature TEXT` | Applicable work for the named subject |
| `tix knowledge --symbol NAME --file PATH` | Applicable work for the symbol in that repository-relative file |
| `tix search QUERY` or `tix knowledge QUERY` | Text matches across readable project records |
| `tix history --file PATH` or `tix decisions --file PATH` | History or decisions for a previous-work selector |
| `tix knowledge read ID` | Read a memory, node, comment, or RDF resource by its result ID |

Use `--current-ticket` to select the bound ticket explicitly. Current
selectors check that the signer still holds the binding's claim generation.
Set `TIXOLOGY_TURN_BINDING` to the path of the binding file. If the variable
is empty or set to `-`, use `--ticket ID` or `--phase ID` to select an
explicit scope.
If the bound ticket has no readable phase, use `--ticket ID` to read the
ticket's work. Use `--phase ID` when you know a different readable phase.

The default text page shows up to five results. It includes each source
ID, a short summary, and the relative age when the source has a time.
Use `--brief` to select this format explicitly. Use `--full` for
applicability, verification and other source details. Use `--evidence`
for source IDs and evidence links. Use `--legacy` for the previous
detailed text format and its default limit of 20 results.

Use `--json` for complete response fields and exact times. Its default
limit is 20 for compatibility with scripts. Use `--fields id,kind` to
get a JSON page with only those fields in each row and a default limit
of five. Page information stays in the response. Use `--ids-only` for one ID per line on standard
output. Page instructions go to standard error in this mode.

Use `--limit` to set the page size from 1 to 100. Repeat the query with
the same selectors and the reported `--offset` to read the next page.
Use `--cursor` for `tix list`. Each page uses the current records and
read grants. With a service that cannot page previous work, remove
`--offset` and increase `--limit`. If a graph index is pending or
unavailable, the result can be incomplete. Use a narrower selector if
the graph work limit is reached.

Use `tix knowledge read ID --kind TYPE` if different source types have the
same ID. The kinds are `memory`, `suggestion`, `node`, `history`, `comment`,
`phase`, and `rdf`. Use `ticket:sequence` for a comment. Use an IRI for an
RDF resource. Use `--full` or `--json` to read the available source record.

### Learn in a scope

Successful learning writes print a short acknowledgement with the
record ID and outcome. Use `--full` for the complete receipt in readable
JSON. Use `--json` for the receipt in compact JSON. Use `--legacy` for
the previous receipt text.

Run `tix learn help --ticket ID` or `tix learn help --phase ID` to get
commands for the signed permissions in that scope. Add `--json` to get
the permissions and command list. You can repeat `--ticket` and `--phase`.
All linked paths must allow the operation. In a bound turn, `tix learn help`
and `tix learn record` use the current ticket by default. If
`TIXOLOGY_TURN_BINDING` is unset, they use project-wide task grants by
default. An empty value or `-` stops implicit scope selection. Supply
`--ticket ID` or `--phase ID` to choose a named scope. Supply
`--project-wide` to select project-wide task grants explicitly.

```sh
tix learn record display-check 'The repaired display passed its test.' \
  --ticket display --file src/output.rs --component output \
  --confidence verification --evidence test:display-check --ttl 86400
tix learn read display-check --full
```

Give each record a stable ID. With write permission, `tix learn record`
publishes memory. With suggest permission only, it saves a suggestion.
Use `--publish` to require publication. Use `--suggest` to request review.
Use `tix learn read ID --suggestion` to read a suggestion. Suggestion approval
or rejection requires a different signer with approval permission.
Use `tix learn approve ID` or `tix learn reject ID` for that decision.

Use one lifetime flag. Use `--ttl SECONDS`, `--expires-at UNIX_SECONDS`,
`--until-ticket ID`, `--until-phase ID`, `--until-session TICKET:GENERATION`,
`--until-run TICKET:ENROLLMENT`, `--until-version TRACK:VERSION`,
`--until-revision TICKET:REVISION`, or `--permanent`. Use the lifetime scope
rules in [AK09](#set-memory-lifetime-ak09). A project administrator can
run `tix learn activate-version TRACK VERSION --expected-version CURRENT`.
For the first version on a track, omit `--expected-version`.

Use `tix learn confirm ID --expected-sequence N` to confirm a record or
change its lifetime. Supply a lifetime flag to renew it. Use `tix learn
challenge ID --expected-sequence N` to dispute a record. Use `tix learn
replace ID SUCCESSOR TEXT --expected-sequence N` to save a successor with
the same scope. Use `tix learn retire ID --expected-sequence N` to end a
record. Use zero before the first lifecycle change. Read the current record
before you resolve a sequence conflict.

For a duplicate ID or an interrupted record request, the CLI reads the
record with the same signer. It checks the author, scope, body, confidence,
evidence, and lifetime. An exact match gives the stored result. A different
record gives a conflict. If the write outcome is still unknown, read the
record before you retry. Keep the same ID, scope, and content for that retry.

After a lost response to a challenge, replacement, or retirement, the CLI
reads the receipt for the next sequence. It checks the signer, action, and
evidence. For a replacement, it also checks the successor. If the outcome
is still unknown, run `tix learn receipt ID N` with the next sequence and
the original signer. Compare the receipt with the requested change. A
receipt requires current read and write permission and the retained scope.
Before retrying a version activation, use `tix learn version TRACK` to
check the active version.

Run the signed CLI check against SQLite or local workerd.

```sh
python3 -B qa/agent_knowledge_cli.py --host native --profile 120
python3 -B qa/agent_knowledge_cli.py --host workerd
```

## Use project knowledge during an assignment (AK13)

Agent-turn 0.25.0 includes [`agent-turn:tix-knowledge`](../integrations/agent-turn/skills/tix-knowledge/SKILL.md).
Use it when the task and source leave a question about unfamiliar behavior,
a recurring failure, an earlier attempt, a decision, or a file's history.
Start with one exact subject in the authorized scope.
Check the cited evidence and its current applicability.
Stop when the evidence answers the question.
Skip knowledge lookup when the task and source give the answer.

Use [record-findings](../integrations/agent-turn/skills/record-findings/SKILL.md)
to record evidence on the tix or to propose new work.
Use memory for a fact another worker can verify and reuse.
Select a finite lifetime and check the signed learning permissions before a write.
Remove sensitive data from the body and evidence references.
If the project requires review, give the memory suggestion to a different
authorized signer.
Read the saved record before handoff.
Leave unmanaged workspaces unchanged.

Run the examples against signed local projects.

```sh
python3 -B qa/agent_knowledge_guidance.py --host native
python3 -B qa/agent_knowledge_guidance.py --host workerd
python3 -B qa/plugin_discovery.py
```

## Check fresh builders and retrieval cost (AK15)

Run the offline checks first. These commands use synthetic data.

```sh
python3 -B qa/test_agent_knowledge_trials.py
PYTHONPATH=crates/native/scripts python3 -B qa/test_agent_knowledge_path_hook.py
TIX_WORKFLOW_LEAN=/path/to/lean cargo test --locked --manifest-path crates/workflow-lean/Cargo.toml --test agent_knowledge
export PYTHONPATH=crates/native/scripts
for host in native workerd; do
    for check in invariants brief path_policy managed_brief; do
        python3 -B "qa/agent_knowledge_${check}.py" --host "$host"
    done
    python3 -B qa/agent_knowledge_search.py --host "$host" --profile 500
done
```

Use Lean 4.36.0. Compare the normalized brief digests from both hosts.
Check the ranking vector in `qa/fixtures/agent-knowledge-invariants.tsv`.
The test maps the score order to matches in the memory body and ID.
It excludes the unreadable and expired records before it counts the hits.
The second hit must be the current session record.
Revoke the grant. The same search must return zero hits.

### Run the optional model trials

This command uses the signed-in Codex account and consumes model tokens.
Run it once for each qualification. Keep the summary and each trial result.
Investigate a failure before you run a new qualification.

```sh
python3 -B qa/agent_knowledge_trials.py --run
```

Each process gets a temporary workspace, a synthetic `AGENTS.md` and an execution brief.
The local `./tix` fixture supplies the project evidence.
The builder can read the fixture and propose a change.
An offline check reviews the proposed action and replacement text.
The trial does not apply the change or send a handoff to dev.
The crash cases use separate processes and a simulated receipt.
Use the signed host checks for actual claim, policy and permission behavior.

### Interpret the December 15 qualification

The [trial results](agent-knowledge-trials.json) include unsuccessful samples.
Each row records one fresh Codex 0.177.1 session with gpt-6.2-sol.
The runner used two concurrent processes at most and a 75-second limit per case.
The crash pair ran in sequence. The runner did not set a sampling seed or temperature.
The baseline and skill variants received the same task and files.
The skill variant also had the shipped skill with local executable names.
A skill installation does not establish that the agent read it.

| Revision | Scope | Accepted cases | Accepted edits | Tool calls | Excess knowledge calls | Total ms | Tokens per accepted edit |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 7f68e132 | First full run | 4/14 | 0 | 63 | 7 | 576826 | undefined |
| cf162767 | Shared startup guidance and action descriptions | 8/14 | 3 | 13 | 1 | 410031 | 152886 |
| 7485e790 | Four handoffs and both comparison pairs | 6/8 | 3 | 14 | 2 | 259837 | 126706 |
| 630c1df9 | Discretionary pair with fixture help | 2/2 | 2 | 6 | 0 | 63657 | 67817 |

Sum input and output tokens across all attempts in each row.
Divide by the number of accepted proposed edits. Round to the nearest token.
Input includes cached tokens. Output includes reported reasoning tokens.
Elapsed time is the sum of process durations.
The provider gave no billing rate. Supply all three price arguments to calculate a USD estimate.
The first interrupted pilot had a tool environment error. See AK15 for the pilot observations.

All ten workflow cases passed across the second run and the targeted handoff checks.
In the third run, both routine variants made zero knowledge calls.
Both discretionary variants found the answer but also tried an unsupported command.
The fixture now lists its exact supported syntax in local help.
In the final pair, each variant made one knowledge query.
Neither process explicitly read the skill file in that pair.
These single samples cannot establish a cost advantage for the skill.
The runs used different revisions and scopes. No single full run passed every case.
