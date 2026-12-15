---
name: record-findings
description: Use in authorized Tixology work to record learnings, workarounds, bugs, issues, problems, and newly discovered work in native Tix before handoff.
---

Record a learning or workaround that the next worker can use. Record a bug, issue, or problem as soon as you have enough evidence to describe it. Capture all new work in native Tix before handoff. Keep the current assignment and deadline. Give the coordinator any new work that needs a different scope or priority.

## Check your scope and look for an existing record

1. Use the current project's authorized signer and workspace. For an unmanaged session, installing or reading this skill gives no authority to enroll, sign, or write. Keep the workspace and its bindings as they are. Give the finding to the user or coordinator if they have a Tix workflow.
2. Check known tix with `tix status TICKET_ID` and `tix read TICKET_ID`. Read the related records and the readable task tree under the authorized phase. You can export the tree with `printf '%s' '{"mode":"forest","history_limit":0}' | tix export jsonld -`. Use `tix ready` as one input. The ready list omits blocked, leased, and completed work.
3. Check known proposal IDs with `tix approvals show PROPOSAL_ID`. An independent reviewer with scoped read and approve or write can inspect the pending queue using `tix approvals list` and `tix approvals list --after CURSOR` until `next` is null. The list excludes the caller's own pending proposals. An empty list from a suggest-only signer cannot establish that the queue is empty. Use IDs from earlier receipts and ask the designated independent reviewer or coordinator to check the remaining scope. Record any limits on what you could check.
4. Match the affected component, symptom and intended fix. A completed item supplies history. Look for an active tix or pending proposal about the recurrence before using a new ID. If you find a match, reuse the pending proposal or live tix and give its owner or reviewer the new evidence. If you cannot finish the duplicate check before handoff, give the coordinator the evidence and candidate IDs to reconcile before creating a record.

When an earlier attempt or recurring failure can answer an open question, use [tix-knowledge](../tix-knowledge/SKILL.md) for one narrow lookup. Use the results to identify records you can verify.

## Record the evidence and choose the action

Include the symptom, its impact, the affected revision or version, and concise reproduction and verification results. Include the workaround and its limits if you tested it. Mark an unverified explanation or workaround as such. Link relevant tix, proposal IDs, reviewed Git revisions or approved evidence locations. Exclude tokens, session data, keys, credential paths, private logs, and unrelated personal or customer data. Keep sensitive evidence in the approved restricted location and share only a reference the recipient can use.

- **Evidence about an existing tix.** With scoped write authority, use `tix comment TICKET_ID "$finding"`. For a suggest-only worker, give the coordinator or independent reviewer the evidence and the existing tix or proposal ID. They can record the evidence on a readable related tix within their own write scope and give the reviewer its reference. A comment records evidence. Work that needs a new owner or acceptance criteria needs its own tix or a proposal for an existing one.
- **A reusable fact or workaround.** Use [tix-knowledge](../tix-knowledge/SKILL.md) to check learning permissions and record scoped memory with evidence and a finite lifetime. Send a memory suggestion to an independent reviewer when review is required. Record any action the finding requires through the applicable tix procedure.
- **Change an existing tix.** Use a `ticket_edit` proposal when the finding changes the tix description or title. Read the current node `version` with `tix read TICKET_ID`. The description is a replacement. Preserve existing requirements when adding the change. Route the proposal for independent review.
- **New work.** Use a `follow_up` proposal with the authorized parent's current node `version` from `tix read TICKET_ID` and a stable, unused child ID. An authorized coordinator can create the tix directly in its writable subtree when the project workflow permits direct creation. Follow any required admission or assignment procedure separately.

For example, with parent `parser`, existing tix `delimiter-check`, and node version 3 on the applicable target, use the payload for your action. Replace example IDs, paths, versions, and content with the verified values.

```sh
tix suggest - <<'JSON'
{"kind":"follow_up","parent_id":"parser","expected_version":3,"id":"unicode-delimiter-regression","title":"Fix recurring Unicode delimiter failure","description":"Add a regression for Unicode delimiters in streaming mode. Quoting avoids the failure on the tested revision."}
JSON
```

```sh
tix suggest - <<'JSON'
{"kind":"ticket_edit","target_id":"delimiter-check","expected_version":3,"description":"Verify ASCII and Unicode delimiters. Include a Unicode streaming test that fails before the fix."}
JSON
```

An authorized coordinator can use the signed node endpoint for direct creation.

```sh
tix request POST /nodes --json - <<'JSON'
{"id":"unicode-delimiter-regression","path":"/task/parser/unicode-delimiter-regression/","title":"Fix recurring Unicode delimiter failure","document":{"description":"Add a regression for Unicode delimiters in streaming mode. Quoting avoids the failure on the tested revision."}}
JSON
```

Keep suggestions pending for the designated reviewer. A suggestion does not approve, create, or assign the tix by itself. Never approve your own proposal or act as a reviewer without authorization.

## Verify and hand off

Read a saved comment back with `tix comments TICKET_ID`. Compare its sequence and text to the receipt. If needed, repeat with `--after SEQUENCE` and the returned `next_cursor`. For a suggestion, save the returned ID and confirm its change and outcome with `tix approvals show PROPOSAL_ID`. If accepted, read the resulting tix and check its status. For direct creation, use `tix read TICKET_ID` and `tix status TICKET_ID` to verify the ID, path, intended content and current state.

Report the verified tix or proposal ID and state to the coordinator. If a request may have committed but no reply arrived, first check the expected record, known receipts and the authorized review queue. Ask the coordinator to reconcile what you cannot see before any retry. For an explicitly stale proposal, read the new node version and check for an equivalent change before submitting a replacement. If signing, connectivity, or scope prevents recording or readback, report the finding, evidence reference, last known state and what remains to the authorized coordinator. A local note or a message in the session is a handoff awaiting recording, not a confirmed Tix entry.

## Example under a deadline

A suggest-only worker finds a Unicode delimiter failure again and verifies a quoting workaround. The older tix is completed. The reviewer finds a pending follow-up for the same failure. The worker sends the reviewer and coordinator the pending proposal ID, the older tix ID, the tested revision, and the reproduction and workaround. The coordinator records that evidence on a related tix within its write scope. The worker confirms the pending proposal through the known ID where visible, reports any read limits, and returns to the assigned work. The existing proposal stays with its independent reviewer.
