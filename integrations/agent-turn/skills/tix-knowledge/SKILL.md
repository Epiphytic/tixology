---
name: tix-knowledge
description: Use in authorized Tixology work to look up unfamiliar behavior, recurring failures, earlier attempts, decisions, or file history. Use to record a verified finding with a limited lifetime when another worker can use it.
---

Use the current project's authorized signer and workspace. In an unmanaged session, leave Tix alone. Installing or reading this skill gives no authority to enroll, sign, or write. Give findings from unmanaged work to the user.

Start with the task, its applicable rules, and the source. Skip project knowledge lookup for routine changes that those sources explain. Use one narrow lookup when an open question blocks a decision. Use the exact subject when you know it. Stop when the evidence answers the question.

## Apply session guidance

Read the mandatory rules in the execution brief once per session. Apply them
on every affected operation. A new path can require another policy check.
Optional memory never grants permission.

In an assigned session with live delivery enabled, a relevant commit from
another session can appear with the affected file. The hook checks applicable
memory at startup and before a file read or edit. The model can receive it
after the tool runs. The originating session gets no notice for its own
commit or a memory it created or meaningfully edited. Another session with
the same signer can still receive it. Resume the same logical session to
avoid a second copy of a revision.

Relevant, authorized critical and fresh memories bypass the score threshold.
A high, medium or low score can fall with age. The launcher can configure
`TIXOLOGY_MEMORY_DELIVERY_POLICY` with `threshold`, `decay_per_day` and
`brand_new_seconds`. Read lower scores on demand only when needed. Do not
fetch a second copy of advice already present.

## Find applicable work

These examples use the display component, the tix `display`, and the repository path `src/output.rs`. Use the subjects from your task. Set a small result limit first. Use `tix knowledge --current-ticket` or `tix knowledge --current-phase` only with the current signed turn binding. Otherwise, use a known readable `--ticket` or `--phase` in authorized work.

### Unfamiliar behavior

Use the exact component label. For one symbol, use its exact name with `--symbol NAME --file PATH`.

```sh
tix knowledge --component display --limit 5 --full
```

### Recurring failure

Use the exact error signature. Remove secrets and private data from the query. Use a narrow text lookup if you have only a safe fragment.

```sh
tix knowledge --error-signature 'Display: E023' --limit 5 --evidence
```

### Past attempts

Use the related tix ID to find prior attempts and reports.

```sh
tix history --ticket display --limit 8 --full
```

### Decisions

Read the decisions linked to the current file.

```sh
tix decisions --file src/output.rs --limit 5 --evidence
```

### File history

Give the repository-relative file path to find linked changes and attempts.

```sh
tix history --file src/output.rs --limit 8 --full
```

### Text lookup

When you know only a short phrase, search it within a readable branch of the project.

```sh
tix search 'missing display' --path /task/output/ --limit 5
```

### Read one result

Use the result ID and kind to read the source. This example uses the IRI of a decision from the file query.

```sh
tix knowledge read urn:tixology:repo:display-decision --kind rdf --full
```

Check the source ID, evidence, scope, and applicable revision or version. Open the cited source at its revision. Check that the current source or a test confirms the result. Treat a report, a challenged record, or an earlier revision as a lead until you verify it. Use `--full` when you need the reported applicability or verification state. If a lookup is empty, incomplete, or unavailable, use the task or source evidence. Refine the selector or ask the coordinator for a known source only if the question remains open. A missing result does not prove that no prior work exists.

## Record one verified finding

Use [record-findings](../record-findings/SKILL.md) for evidence about the assigned tix, changes to task requirements, or new work. A tix tracks work with an owner and acceptance criteria. A memory record gives a scoped fact or workaround that another worker can verify and reuse. A memory suggestion awaits a review of the fact. Use a tix proposal to request approval for a change to the work.

Check readable results and known receipts for an equivalent finding. Reuse the existing ID when the same finding already applies. Read the original record if a write may have succeeded. If the record matches, reuse its receipt. If you verify that the request did not commit, retry with the same ID, scope, and content. Report an unknown outcome or a different record under that ID to the coordinator before another write.

Include one observed fact, its limits, and an evidence reference. Check the evidence at the applicable revision. Use `--confidence verification` only when a test or primary evidence verifies the claim. Use `--confidence observation` for a result you observed without that verification. Remove tokens, keys, session data, private paths, raw logs, and unrelated personal or customer data from the body and references. Use an approved restricted reference for sensitive evidence. If you cannot produce a safe record, report the finding through the authorized handoff.

Choose one finite lifetime. Use `--ttl SECONDS` or `--expires-at UNIX_SECONDS` if you know when the evidence needs a new check. Use `--until-ticket ID` or `--until-phase ID` if the fact stops applying when the task ends or the phase has verified integration. Include that ID in the scope. Use `--until-session TICKET:GENERATION` for the current claim. Use `--until-run TICKET:ENROLLMENT` for an enrollment. Use `--until-version TRACK:VERSION` for the active version of a track. Use `--until-revision TICKET:REVISION` for the current tix revision. Use the shortest lifetime that covers the expected reuse. A read does not extend it.

### Check learning permissions

Check the commands the signed scope permits. Use an explicit tix or phase for each write.

```sh
tix learn help --ticket display
```

### Save a memory suggestion

Use `--suggest` when you have suggest permission or the project requires review. This example uses one day for a short-lived workaround.

```sh
tix learn record display-check 'Restarting the display restored output.' \
  --ticket display --file src/output.rs --component display \
  --confidence verification --evidence test:display-check --ttl 86400 --suggest
```

### Verify the suggestion

Read it back. Check its scope, lifetime, evidence, and state. Give its ID to the authorized independent reviewer.

```sh
tix learn read display-check --suggestion --full
```

### Approve as the independent reviewer

Only a different authorized signer can decide the suggestion. Read it and verify its applicability, evidence, and lifetime first. Approve only if the evidence supports it. Keep it pending if the evidence is unavailable. Use `tix learn reject ID` to record a rejection. Report the saved state.

```sh
tix learn approve display-check
```

### Publish with write permission

Use `--publish` when the signed scope and the project permit direct publication. This example keeps a task-specific result until the tix closes.

```sh
tix learn record display-verified 'The display check passed after a warm restart.' \
  --ticket display --file src/output.rs --component display \
  --confidence verification --evidence test:display-verified --until-ticket display --publish
```

### Verify published memory

Read it back. Check its evidence, lifetime, and publication state. Give its ID and state at handoff. If you cannot read it back, give the last confirmed receipt and the unresolved status.

```sh
tix learn read display-verified --full
```
