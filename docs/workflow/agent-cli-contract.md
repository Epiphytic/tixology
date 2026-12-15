# Agent CLI contract and baseline

Use this contract for instructions that start an agent or resume its work.
The baseline measures four bounded interactions with a synthetic local CLI.
Ten offline checks use the released CLI to confirm the command syntax and
the advertised claim protocols.

## Role help

Give the agent its role, scope, assignment ID and pinned revision in its
first input. Give it the permitted commands and the condition for the next
action. Use the signed execution brief for an active assignment. Read the
assignment again if the brief is missing, incomplete, or out of date.

A builder uses the assigned task ID with `tix status ID` and
`tix comments ID --after SEQUENCE` when it needs current status or newer
updates. A reviewer or integrator uses the applicable workflow queue, for
example `tix ready --stage review --phase PHASE` or
`tix ready --stage integration --phase PHASE`. Include the exact artifact
identifier and required evidence in the review input. Give approval and
coordination roles their authorized source and operation for the configured
workflow. If a required source is unavailable, report the blocked step.

Use `tix learn help --ticket ID --json` to read learning permissions and
commands for a ticket. The response contains `scope`, `permissions` and
`commands`. A suggestion grant can permit `--suggest`. Direct publication
requires the write grant. The service checks grants when it processes each
command. A missing or unreadable ticket produces the same scoped help error.

## Role preflight

Use preflight before you take or resume the current role. Run it in the
intended Git worktree with the exact effective work revision.

```sh
tix preflight TASK --role builder --revision 3 --json
tix preflight TASK --role ontology-reviewer --revision 3 --offline
```

Select `coordinator`, `builder`, `ontology-reviewer`, `technical-reviewer`,
or `integrator`. Select the independent review role specified by the
workflow. The coordinator check follows the current coordinator step for
that ticket. A plain builder ticket uses the ordinary claim gates. Managed
roles use the qualified workflow projection for the selected signer.

Run the online check in the existing signing session. It uses the
launcher's selected project or the explicit `--origin` and `--project`.
The service checks the revision, prerequisites, scoped authority,
recorded evidence, and handoff for the current role. For a lease
acquisition, it checks schedule capacity, lease retry limits, and budget
availability. A ready report applies to the current read. The acquisition
or transition still performs its own checks.

The CLI checks the local Git tool, the pinned worktree when available, the
working tree status, and the required artifact object. Preserve local
changes before using a clean checkout. A provider attestation must come
from the integration adapter. Use `--offline` for the local checks when
service evidence is unavailable.

The CLI and the signed `GET /tasks/ID/preflight?role=ROLE&revision=N` use
`role-preflight-v1`. The report contains the task ID, role, verified signing
principal, expected and effective revisions, workflow digest, transition,
artifact head, and
`checks`. Values that require unavailable evidence are null. Each check
contains `check`, `status`, `code`, and `action`. The statuses are
`pass`, `failed`, and `unavailable`. Every failed or unavailable check
supplies a corrective action.

| Exit | Result |
| --- | --- |
| 0 | All checks passed. |
| 1 | One or more checks failed. |
| 2 | The command input is invalid. |
| 4 | No check failed, and at least one result is unavailable. |

The service returns a report for a readable ticket even if a gate fails.
A missing or unreadable ticket returns the same scoped error.

## Capture and recovery

1. Give each capture a stable ID and a readable scope.
2. Link the observation to evidence. Select the applicable confidence.
3. Use `--body-file` for a file or `--body-file -` for standard input.
4. Read the result disposition before reporting that the record is available.

Use this form for a suggestion when the scoped help permits suggestions.

```sh
tix learn record replay-observation --body-file observation.txt \
  --confidence verification --evidence test:replay --ticket demo-17 --suggest --json
```

Use [memory criticality and session origin](memory-criticality.md) to label
published evidence, declare a bounded new period, or identify the logical
session that recorded it.

After a lost response, read the record or receipt before you retry. A
recovery report identifies the failing operation and reason. The report
alone cannot confirm that a write took effect. Use
`tix trace recovery-report --run-id RUN` for the selected project. Use
`--local` to read failures that have no resolved project in the current
checkout or directory. Check `coverage` for known dropped or evicted events.
A project administrator can use `tix stale --phase PHASE` to inspect lease
expiry and verified progress before choosing a recovery action. Use a trusted
[local evidence replay](stale.md) to evaluate worker visibility and bounded waits.

For a lost lifecycle response, read `tix learn receipt ID SEQUENCE --json`.
Compare the ID, sequence, actor, action and evidence with the attempted
change. For a replacement, also compare its ID and read its record with
`tix learn read SUCCESSOR --json`. If the evidence matches, report the
existing receipt and continue. If evidence is unavailable or conflicts,
report the uncertain outcome. When the same request can be retried, preserve
its stable ID, operation key and preconditions where applicable.

## Output, pages and errors

- Use the documented JSON output for automation. Read fields by name and
  accept additional fields. Preserve the command-specific format version
  when the output supplies one. Use text help for people.
- Put the result on standard output and diagnostics on standard error. Use
  the exit status before you parse the output. The baseline checks that
  invalid CLI input exits with status 2 and empty standard output.
- For the commands in this contract, status 0 indicates successful
  completion, status 1 indicates failure, status 2 indicates invalid input,
  and status 3 indicates an uncertain write outcome where the command
  supports that outcome. An empty successful page is a result.
- For search, use the returned `next_offset` with the same query and filters
  until the continuation is absent. Use a limit between 1 and 100. For
  comments, use the last accepted sequence as `--after`. Follow the queue's
  own continuation when it supplies one. Preserve its scope and filters.
  Keep a bounded number of pages in an agent turn. Report the continuation
  when work stops at that bound.
- Use scoped IDs, recorded status, elapsed time and sanitized evidence in
  shared output. Remove credentials, authorization headers, lease tokens,
  signing material, private paths, raw bodies and sensitive query values.
  Keep private diagnostic output in the authorized local session. Share
  only counts and pass or fail results from this baseline.
- Check local claim support with `tix claim-next --capabilities` before using
  a protocol such as `execution-brief-v1`. Check service support separately.
  If the service lacks that protocol, use the documented legacy context for
  the existing assignment when the workflow allows it. Report a blocker if
  a required protocol is unavailable. Keep the current assignment, scope
  and receipt when switching between supported versions.

## Run the pinned baseline

Run from the repository root with Python 3.14.5. The fixture is
[agent-cli-baseline-v1.json](../../qa/fixtures/agent-cli-baseline-v1.json).
It records source revision `14d395a2a02cf292c60337071bf94c9d01997f98`,
released Tix `1.38.0`, Codex CLI `0.177.1` and model `gpt-6.2-sol`.

```sh
python3 -B -m unittest discover -s qa -p test_agent_cli_baseline.py
python3 -B qa/agent_cli_baseline.py --native
python3 -B qa/agent_cli_baseline.py
python3 -B qa/agent_cli_baseline.py --agent --timeout 45
```

The scripted run checks the fixture responses. The repeat test sends the same
capture twice and checks one retained receipt. The native run invokes help,
version, capabilities and one invalid argument. These checks have no server
or signing dependency.

The optional agent run starts a fresh ephemeral Codex session in a temporary
directory for each case. It uses read-only sandboxing, low reasoning effort,
and the installed client's model authentication. It loads synthetic data into
the workspace. It does not load user Codex configuration or pass Tix settings
to the model process. It keeps the JSONL transcript in memory and emits only
measurements. If a case fails its acceptance check, the command returns 1
after it prints every available case result.

Success requires the scoped fixture commands in order and the expected JSON
answer. The discovery case also permits each documented preparation help
command once, before the scoped lookup. The runner counts known tool events
once per item ID. It stops at the eighth distinct tool attempt or at the
time limit. Diagnostic output contains counts and fixed failure categories. In the read-only agent run, the harness counts a completed fixture
capture as a simulated write. It counts further completed captures as
duplicate attempts. The scripted replay test checks the fixture's persistent
receipt count separately. These scenarios do not measure SQLite or workerd
performance, verify a real signature, or issue a live signed request.

Total tokens include input and output. Cached input is a subset of input.
A null usage field means the session did not complete with a usable token
report. A session stopped by the time or tool limit has null token fields.
Elapsed time includes subprocess startup and completion. It excludes fixture
setup. Each case is one observation. Model delays and cache availability can
change on a repeat run.

## Recorded results

Host was macOS 26.6 on arm64. The fixture SHA-256 was
`bfa02d7eab8f093ee63e4de63a771e2a8900f2d195189d00922d6cb035d874a6`.
Nine fixture tests and ten native CLI checks passed. The scripted results
used one CLI call per case for discovery, capture and diagnosis. Recovery
used two calls. These four cases passed in 19 ms, 19 ms, 19 ms and 38 ms
with zero duplicates. The scripted run did not use model tokens.

The first fixture rejected all general help commands. In the capped
diagnostic with that fixture, seven of eight tool attempts returned the
fixture's unsupported-command error. The tool limit stopped the session at
13,940 ms. The eighth attempt had no reported exit. This session produced no
complete token report. The current fixture supplies help for the discovery
case, and the current runner discards usage from incomplete sessions.

Each fresh session below ran once, in sequence. The fixture rejected seven
attempts each for capture and diagnosis and six for recovery. The remaining
attempts had no reported exit when the runner stopped. These cases had no
matching completed fixture command. The failure counts describe the synthetic
fixture. The native checks cover the released CLI syntax separately.

| Case | Result | Duplicate captures | Tools | Matching commands | Total tokens | Cached input tokens | Elapsed (ms) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Discovery | Pass | 0 | 4 | 1 | 78,952 | 68,505 | 22,227 |
| Capture | Tool limit | 0 | 8 | 0 | null | null | 15,150 |
| Diagnosis | Tool limit | 0 | 8 | 0 | null | null | 27,041 |
| Recovery | Tool limit | 0 | 8 | 0 | null | null | 19,398 |
