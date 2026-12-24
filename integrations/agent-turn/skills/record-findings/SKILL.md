---
name: record-findings
description: Use in authorized Tixology work to record learnings, workarounds, bugs, issues, problems, and newly discovered work in native Tix before handoff.
---

Record a learning or workaround that the next worker can use. Record a bug, issue, or problem as soon as you have enough evidence to describe it. Capture all new work in native Tix before handoff. Keep the current assignment and deadline. Give the coordinator any new work that needs a different scope or priority.

## Check your scope and capture the finding

1. Use the current project's authorized signer and workspace. If the session has no authorized signer, give the finding to the coordinator. Installing this skill gives no sign or write permission.
2. For a known tix, read it with `tix read TICKET_ID`. Verify that it covers the finding. For a known pending proposal, use `tix approvals show PROPOSAL_ID` if your scope permits it. Before filing a new finding, run `tix code search "<topic>" --limit 5` and `tix search "<topic>" --path /spec/repository/ --limit 5` so the record cites existing implementation modules and capabilities.
3. For new work, run `tix add "FINDING TITLE" --parent PARENT_ID --description "$finding" --idempotency-key FINDING_KEY`. Omit the parent only when the current turn supplies a binding. Add `--dry-run` when you must choose the destination before writing. Read the `duplicates` field in the reply. The reply ranks readable unfinished tix and gives the match reasons.
4. Compare the symptom, component, and intended fix with the relevant candidates. If an existing tix covers the finding, attach the evidence to it. If a policy blocks the new record, give the coordinator the candidates or use an authorized attachment. If the reply marks the scan as incomplete and you need more information, use one narrow lookup or ask the coordinator.

Pending proposals appear in the scoped approvals queue. Use the [pending follow-up review procedure](../phase-dependency-review/SKILL.md#check-pending-follow-ups-before-approval) when you review a follow-up for approval.

When an earlier attempt or recurring failure can answer an open question, use [tix-knowledge](../tix-knowledge/SKILL.md) for one narrow lookup. Use the results to identify records you can verify.

## Record the evidence and choose the action

Include the symptom, its impact, the affected revision or version, and concise reproduction and verification results. Include the workaround and its limits if you tested it. Mark an unverified explanation or workaround as such. Link relevant tix, proposal IDs, reviewed Git revisions or approved evidence locations. Exclude tokens, session data, keys, credential paths, private logs, and unrelated personal or customer data. Keep sensitive evidence in the approved restricted location and share only a reference the recipient can use.

For any finding or ticket that proposes a code-search or ontology-search improvement:
- Only propose generalizable changes to ranking, tokenization, symbol extraction, ontology modeling, token budgeting, or skills. Do not propose dataset-specific hacks, query memorization, or Tixology-specific special cases.
- Include the mandatory proof gate: reproducible before/after proof demonstrating measurable improvement in accuracy, relevance, or token efficiency, with zero regression on the held-out generalization query set.
- Require re-running `python3 -B qa/code_search_comparative_benchmark.py --update-published` and updating `docs/benchmarks/code-search.md` and `docs/benchmarks/code-search.json` in the same pull request while preserving previous commit-tagged rows in the progression history table.

- **Evidence about an existing tix.** With scoped write authority, use `tix add "FINDING TITLE" --attach TICKET_ID --description "$finding" --idempotency-key FINDING_KEY`. Repeat the same key and inputs to recover the receipt. For a suggest-only worker, give the coordinator or independent reviewer the evidence and the existing tix or proposal ID. They can record the evidence on a readable related tix within their own write scope and give the reviewer its reference. A comment records evidence. Work that needs a new owner or acceptance criteria needs its own tix or a proposal for an existing one.
- **A reusable fact or workaround.** Use [tix-knowledge](../tix-knowledge/SKILL.md) to check learning permissions and record scoped memory with evidence and a finite lifetime. Send a memory suggestion to an independent reviewer when review is required. Record any action the finding requires through the applicable tix procedure.
- **Change an existing tix.** Use a `ticket_edit` proposal when the finding changes the tix description or title. Read the current node `version` with `tix read TICKET_ID`. The description is a replacement. Preserve existing requirements when adding the change. Route the proposal for independent review.
- **New work.** Use `tix add` to create or suggest the tix in the authorized parent scope. Confirm the returned mode and ID. Follow the admission and assignment procedures for that scope.

Use a `ticket_edit` to replace a description. Set `expected_version` to the current version.

```sh
tix suggest - <<'JSON'
{"kind":"ticket_edit","target_id":"delimiter-check","expected_version":3,"description":"Verify ASCII and Unicode delimiters. Include a Unicode streaming test that fails before the fix."}
JSON
```

Keep suggestions pending for the designated reviewer. A suggestion does not approve, create, or assign the tix by itself. Never approve your own proposal or act as a reviewer without authorization.

## Verify and hand off

Read an attachment back with `tix comments TICKET_ID`. Compare the comment sequence and text to the capture receipt. If needed, repeat with `--after SEQUENCE` and the returned `next_cursor`. For a suggestion, save the returned ID and confirm its change and outcome with `tix approvals show PROPOSAL_ID`. If accepted, read the resulting tix and check its status. For direct creation, use `tix read TICKET_ID` and `tix status TICKET_ID` to verify the ID, path, intended content and current state.

Report the verified tix or proposal ID and state to the coordinator. If a request may have committed but no reply arrived, repeat the exact capture with the same key and inputs. If the capture is unavailable, check the expected record or the known proposal receipt. Ask the coordinator to reconcile what you cannot see before any retry. For an explicitly stale proposal, read the new node version and check for an equivalent change before submitting a replacement. If signing, connectivity, or scope prevents recording or readback, report the finding, evidence reference, last known state and what remains to the authorized coordinator. A local note or a message in the session is a handoff awaiting recording, not a confirmed Tix entry.

## Example under a deadline

A suggest-only worker finds a Unicode delimiter failure again and verifies a quoting workaround. The older tix is completed. The reviewer finds a pending follow-up for the same failure. The worker sends the reviewer and coordinator the pending proposal ID, the older tix ID, the tested revision, and the reproduction and workaround. The coordinator records that evidence on a related tix within its write scope. The worker confirms the pending proposal through the known ID where visible, reports any read limits, and returns to the assigned work. The existing proposal stays with its independent reviewer.
