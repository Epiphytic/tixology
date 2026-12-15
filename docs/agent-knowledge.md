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

## Integration order and ownership

Start each dependent task after the prerequisite merges and passes its checks.
Reserve migration 0107 for AK02 progress, 0108 for AK04 policy selectors,
0109 for AK03 progress order, 0110 for AK08 memory, and 0111 for AK10 search.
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
