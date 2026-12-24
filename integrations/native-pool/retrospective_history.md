# Retrospective evidence collection

Run from a Tix workspace with read access. Choose an explicit batch of up to
50 native task IDs. Include completed work when collecting recent acceptances.

```bash
page=$(tix list --phase ci-migration --newer-than-seconds 604800 --include-completed --limit 50 --json)
printf '%s' "$page" | jq -r '.items[].id' |
  xargs python3 -B integrations/native-pool/retrospective_history.py --state "$HOME/.tix-retrospective" --pages 2
```

For bounded backfill use `--older-than-seconds 604800` instead. Pass a non-null
list `.next_cursor` to `tix list --cursor` with the same selection to walk
older tickets. Revisit existing IDs for late events regardless of acceptance
age. The list cursor belongs to the caller. The reader independently saves
each task's action and comment positions in the private state directory.
Repeat the same batch after interruption or a `more_pages` gap. Each pass
reads at most 20 pages per stream per ticket (default two). Output is one
JSON snapshot per ticket including previously collected rows. Replace each
snapshot when refreshing. Do not sum repeated snapshots.

Use the same trusted workspace throughout a batch. Keep the state directory
private to that account. Local history can outlive source retention. Remove
the cache when retiring access. Never give the database or raw CLI responses
to a model. The reader emits task IDs and metadata only. Within a ticket,
`ref` hashes the source and its native identity with SHA-256 over Python
`json.dumps(..., sort_keys=True)` bytes. Recompute with `digest` to trace
an action by [run ID, event ID], a comment by sequence, a workflow receipt
by event ID, an enrollment by enrollment event, or completion by revision.
Action attempt hashes identify runs and comment attempt hashes identify
claims. Workflow attempt numbers refer to the indicated work revision.
A missing revision or attempt is unknown. Times are source observations
in microseconds. A detached decision is a current snapshot without a
decision timestamp. A missing run end alone cannot establish abandonment.

Partial pages, expired cursors, conflicting evidence, unavailable records
and absent workflow pins have explicit gaps. The server may have reclaimed
events before the first scan. The collector cannot reconstruct them.
A transport interruption requires retry. A denied ticket yields no events.
For QA run these commands from the checkout with the Tix CLI on PATH.

```bash
python3 -B -m unittest discover -s qa -p test_retrospective_history.py
PYTHONPATH="$PWD/crates/native/scripts" python3 -B qa/retrospective_hosts.py
```

## Review recurring friction

Pipe fresh snapshots for one project and signer to the local subscription
reviewer. Use the same account that collected the snapshots.

```bash
python3 -B integrations/native-pool/retrospective_history.py \
  --state "$HOME/.tix-retrospective" ci-migration-runners ci-migration-inventory |
  python3 -B integrations/native-pool/retrospective_review.py
```

Check collection success before acting on a report. For authoritative runs
save collector output to a private file, check its exit code, then redirect
the file to the reviewer. Recollect from the source after an upgrade. On
first use the extractor restarts both cursors and marks older rows that
cannot yet be enriched. Keep collecting while more pages are available.

The local reader recognizes English symptom phrases in comments, explicit
Tix versions and reported excess token counts. It keeps only fixed labels,
references and numeric fields. A correction naming a comment sequence
makes that observation ambiguous. Older command records identify only
the program. With debug history enabled, the Codex collector now retains
a fixed set of top-level Tix operation names and drops all arguments.
Codex supplies no durations, so those repeats have no time estimate. Equal completion times cannot establish recovery order.
A later success in the same run and operation indicates possible recovery.
Different invocations of the same command family may concern different work.

Claude Code runs in a temporary directory without tools or MCP servers.
It sees anonymous groups of up to 24 summaries per call. It cannot assign
ticket references, write fixes or supply cost values. Classification is
probabilistic. Check each proposed fix against the source before acting.
Look at excluded observations and coverage gaps too. A ticket with missing
evidence is not a clean control. Counts of distinct attempts omit unattributed
comments. The time estimate covers measured repeat commands only. Token
estimates come from reports and can overlap. No dollar rate is assumed.

## Schedule read-only reviews

Use a stable trusted checkout and the private read-only blocker supervisor
directory. The two jobs share the enrollment and ten-minute launchd wake
schedule. Each has its own lock, journal and log. Scheduling is opt-in.

```bash
root="$HOME/.local/state/tixology/blocker-review"
wake=deploy/hourly-build-check/retrospective_wake.py
python3 -I -B "$wake" --root "$root" --dry-run ci-migration-inventory ci-migration-runners
python3 -I -B "$wake" --root "$root" --enabled --plist \
  --cadence 3600 --lookback 2592000 --size 10 --budget 8 > "$root/retro.plist"
launchctl bootstrap "gui/$(id -u)" "$root/retro.plist"
```

Pause with `launchctl bootout "gui/$(id -u)" "$root/retro.plist"`. Resume
with the bootstrap command. Run with explicit ticket IDs and omit
`--dry-run` for a manual backfill, including history on an open epic.
Repeat the same selection to resume an interrupted manual run. Dry runs
preview candidate evidence with no model calls or progress writes. They
read up to 20 pages per source in memory. Real runs persist two pages per
source per pass and return `collecting` while more remain.

Cadence and lookback use seconds. Scheduled runs scan one page of completed
tickets per due wake in path order. Missed intervals coalesce. Choose
a lookback longer than a full traversal and allow for retries. Each batch
groups only its own tickets. Use explicit backfills for cross-page samples.
The ticket limit is 50 and the collection deadline is 270 seconds. Start
with 10 and lower it for slow reads. After three transient failures the
report retains coverage gaps and the scan can continue to the next page.

Inspect `retrospective.log` and the signer-scoped `retrospectives/*/progress.json`
under the private root. The shared daily budget counts model calls in UTC,
including failed calls. Each reservation precedes its request. A crash before
a valid response is saved can cost another call. Saved responses resume
without further charges. Reports in `batch-*.json` include call counts,
coverage and evidence references. A repeated observation with the same
category and competing explanations does not spend another call.

## Preview and file improvements

Keep the supervisor read-only. Use a separate writer profile with read and
write grants on the intended parent branch. Use a single stable signing
principal for retries since Tix scopes capture keys by principal. Pass
only trusted, owner-only reports produced by the scheduled or manual job.
Select up to 50 distinct source tickets under one parent across the files.

```bash
writer=integrations/native-pool/retrospective_findings.py
python3 -I -B "$writer" --profile "$profile" --signer "$public_key" \
  --parent native-build-pool --confidence medium --minimum 2 "$batch"
```

Inspect the JSON preview. Repeat with `--apply` to submit eligible changes.
The writer checks the dev project and pinned signer, pages through readable
work including completed tickets, rereads source events and verifies each
native capture preview. If a reply is lost, repeat with the same inputs.
A proposal-only grant cannot file directly. Review missing permissions,
changed evidence or incomplete source histories before retrying.

By default two distinct tickets must report the same operation and category
at medium confidence or higher. The writer uses the lowest supplied
confidence across observations after keeping the strongest review of each reference. It publishes opaque references and
measurements. Use the batch IDs to locate the private report and map event
references back to source tickets. Keep those reports for verification.

Use `--policy decisions.json` for an operator-reviewed, owner-only JSON
file. Keep rejection reasons and fix times with the review record.

```json
{
  "status/help": {"target": "existing-issue"},
  "review/steps": {"target": "completed-issue", "fixed_at_us": 1798000000000000},
  "claim/retry": {"reject": "Expected contention during a deliberate race"}
}
```

To clear a false similarity match use `{"distinct": true}` for that key.
A target selects an existing match. For completed work, verify the deployed
fix and supply its UTC epoch time in microseconds. Older observations are
historical. A recurring post-fix symptom starts a regression generation
keyed by the fixed ticket. A timestamp alone cannot establish causality.
Inspect affected versions and keep uncertain matches under human review.
Use the same decisions on subsequent runs to retain suppression.

## Measure adoption

Use an owner-only measurement manifest and the original private review
batches. Keep the report private with the same access controls. Run from
the trusted checkout with a scoped Tix profile and GitHub CLI access.

```bash
umask 077
python3 -I -B integrations/native-pool/retrospective_measure.py \
  --parent native-build-pool --profile "$profile" --signer "$public_key" \
  manifest.json "$batch" > measurement.json
```

This example shows the manifest shape with one illustrative run. Supply
all eligible runs for the comparison, including failures. Use a separate
entry for each workload and give each run to exactly one improvement.

```json
{
  "fixes": [{
    "ticket": "queue-operator-usability",
    "problem": "comments/syntax",
    "pr": 645,
    "review": "Tix comment 3781",
    "before": "1.48.0",
    "version": "1.49.0",
    "deployment": null,
    "adopted_us": null,
    "workload": "queue-operator",
    "attempts": [{
      "task": "example-run",
      "attempt": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "workload": "queue-operator",
      "version": "1.48.0",
      "command_capture": true,
      "collector": "2"
    }]
  }],
  "review_tokens": {}
}
```

GitHub supplies the PR merge commit and time. The operator supplies review
and deployment evidence references. Set deployment and adopted_us only
after verifying the installed version in the target worker population.
Use Unix microseconds and the exact version observed for each attempt.
Match the task class, host, model, limits and command visibility in the
workload key. Keep versions distinct from the collector version.

Use the run digest from action history as attempt. Optional claim is the
claim digest from a turn update when one claim maps to exactly one run.
If a run ended locally after losing its lease, supply local_end_us and
local_outcome from its outbox. Record interventions and tokens only when
observed. Supply review_tokens by batch ID from provider usage including
retries. Missing usage stays unknown. The cost also counts reserved calls.

Rates use observed attempts in each arm. Commands and failures cover the
affected operation. Elapsed time measures the entire attempt. At least
three observations per arm per metric are required. Partial coverage yields
an estimate. Interpret small differences cautiously, especially with
second-resolution run boundaries. A reduction is descriptive and cannot
establish causation. Net tokens subtract review usage only for equal-sized
complete samples. Persistent post-adoption evidence returns through the
scoped writer's preview. Review unresolved cases before filing anything.

## Read the operator report

Run from a stable checkout with the private supervisor root and its current
reader grant. Each invocation checks the signer and live ticket access.
The default view covers the past 30 days. Use inclusive `--since` and
exclusive `--until` Unix seconds to select when batches were reviewed.
The window on each row shows when evidence was collected. The optional
phase filter uses current Tix membership of source tickets.

```bash
root="$HOME/.local/state/tixology/blocker-review"
report=deploy/hourly-build-check/retrospective_report.py
python3 -I -B "$report" --root "$root"
python3 -I -B "$report" --root "$root" --phase harness-retrospectives --since 0 --json
```

To link decisions and deployments, pass `--ledger "$root/ledger.json"`.
Keep this optional file at mode 0600. It accepts the HR05 fixes and review
token totals plus decisions keyed by operation and category. Keep the
writer policy separate. For example, replace the placeholders below with
the actual improvement ID and review batch digest.

```json
{"decisions":{"status/syntax":{"action":"duplicate","ticket":"existing-fix","batches":["batch-digest"]}},"review_tokens":{},"fixes":[]}
```

Use `linked` for an existing target, `duplicate` for a rejected duplicate,
or `rejected` for a dismissed finding. The latter two require batch IDs.
New observations outside those decisions remain unresolved. Release links
use the operator's version. The report reads merge metadata via gh and
compares fresh history. It never invokes the finding writer.

Health covers the scheduler independently of the selection. A stale
scheduler shows stalled after one cadence of grace. Manual backfills
cannot clear scheduled failures. Inspect the latest scan and batch gaps
before interpreting no findings. Daily calls include reservations, even
on failed attempts. Selected calls count completed batches once each.
Partial batches have unknown spend. Net tokens require complete HR05
samples and review usage with no omitted batches. Negative values mean
higher usage. Missing values appear as null in JSON and None in text.

To refresh a private JSON snapshot at load and five minutes past each hour,
install the separate report job from a persistent checkout. Include the
ledger option when generating the plist if applicable.

```bash
plist="$HOME/Library/LaunchAgents/org.epiphytic.tixology.retrospective-report.plist"
python3 -I -B "$report" --root "$root" --plist > "$plist"
launchctl bootstrap "gui/$(id -u)" "$plist"
```

Read `$root/report.json` locally. Check its generation time. A failed
publication attempt replaces the data with an error record. To retire the
job, run `launchctl bootout "gui/$(id -u)" "$plist"` and remove its plist
and snapshot before retiring the reader.

Review time filters select batches. The ledger keeps fixes visible after
the last observation ages out. List successive fixes for a problem in
chronological order. The last one supplies the default ticket link.
An explicit decision takes precedence. A phase containing only part of a
comparison retains the authorized target link and omits the comparison.

## December 24 dev pilot (HR07)

A read-only pilot used the private supervisor profile on the tixology dev
project. The first scheduled launchd run scanned two completed tickets at
Unix time 1798106677. Neither had a candidate in the 30-day window. It
exited successfully without calling the model. Repeating the scheduled
invocation before the next hour returned `early`. The pilot job was then
unloaded. No finding writer was enabled.

### Historical replay

The two-ticket dry run above can be repeated with
`native-build-pool queue-operator-usability`. Compare each returned evidence
reference to `digest(["comments", sequence])`. The original detector found
none of the six reports. Extractor 3 found all six in 4.176 seconds.

| Comment | Reported symptom | Group |
| --- | --- | --- |
| 3712 | Rejected pagination option | comments/syntax |
| 3734 | Resume required a raw request | harness/steps |
| 3736 | Missing heartbeat range | harness/help |
| 3749 | Phase lookup guidance | phase/help |
| 3759 | Signer reprovisioning after worker exit | harness/steps |
| 3768 | Missing slot inspection usage | harness/help |

All four groups map to existing work on `queue-operator-usability`.
Comment 3781 records the merge of [PR 645](https://github.com/Epiphytic/tixology/pull/645)
at `e740a02fb8b7081011d332fec4bc7b693f125945`, included in v1.49.0.
This establishes neither worker adoption nor a savings figure. Signer
lifetime still needs operational evidence. Both tickets lacked workflow
pins. Four collection passes took 16.491 seconds in total. One model call
classified all four groups at low confidence. A 2.924-second manual
replay returned unchanged with zero new calls, batches or tickets.

### Separate sample

The sampling frame was the 95 tickets returned by
`tix list --status completed --newer-than-seconds 259200 --limit 100 --json`.
Reading one action page and one comment page per ticket took 32.91 seconds.
Six had recorded action streams. Reading through those streams showed
six successful endings, eight failed Git commands and one interrupted Git
command. Comments 3715, 3718, 3720 and 3722 identify worker failures.
Reassignment and later integration are recorded in 3725–3729, 3733
and 3752. A successful recorded end alone cannot prove a worker handoff.
No failed terminal run was available in these six streams.

The separate 12-ticket replay used five of the six action-bearing tickets
plus seven completed tickets with recent comments. It included six reports
labelled by inspection (3878, 4083, 4089, 4099, 4101 and 4105), five
recovery or execution controls and the HR06 completion comment as a
negative control. Every ticket lacked a workflow pin and all five action
streams had coverage gaps. There were no captured Tix command retries.
Only comment detection can be evaluated on this sample.

The original dry run detected 4099 alone in 21.250 seconds. After tuning,
the same selection took 20.997 seconds. Six unique observed references
matched six labelled reports, with zero misses, false positives or
duplicate references. This gives 6/6 precision on a small tuning sample.
The reports informed the rules, so this is not an independent estimate
of production accuracy. Keep the two-ticket and medium-confidence filing
thresholds. Explicit reports can identify missing options or documentation,
but contextual errors such as a 404 require an explicit usability heading.
Ambiguous commands retain the generic harness label. Corrections, quoted
examples and negated statements require separate handling.

### Further tuning and independent check

Five additional tickets contained nine troubleshooting observations
(3908, 3922, 3933, 3950, 3986, 3992, 4001, 4012 and 4018). Extractor 3
missed all nine in 8.388 seconds. Extractor 4 recognizes explicit manual
handoffs, conflicting status guidance and requests to correct suggestions.
It detected all nine once in 8.291 seconds after tuning. The two previous
dry runs still returned the same six unique references each in 4.191
and 20.640 seconds respectively. No model calls were needed for dry runs.

With the rules frozen, a separate check read 38 comments across five
tickets in 6.373 seconds through the scoped reader and in-memory snapshot
collector. The tickets were the HAC storage review
`plan-28daf7e4702526e5c8b1a1de96e2d6d73a4a2f0c1c7c9575e36da12498723d8e`,
`plan-7b4f74440586960455b54a8b8b6ffb8b94a3e31f3dec886256ae34329a0ca7d9`,
`macos-retired-nostr-key-cleanup`, `dc-build-connector-662` and
`gcp-compute-plugin`. All five had gaps. Of three labelled usability
comments, the detector caught the rejected JSON option (3873). It missed
the missing release command (3885) and a manual merge hold (3895).
Precision was 1/1, recall 1/3 and duplicate references 0/1. A negative
scan cannot establish the absence of friction. Review explicit reports
manually, especially those containing negation or implicit workarounds.

### Pilot operations

The 12-ticket review took 76.347 seconds across four passes. Together
with the historical replay it used two anonymous Opus calls out of a
three-call daily cap. All groups were low confidence. No new ticket met
the filing threshold. No ticket was created or changed by the reader.
Token and dollar costs are unavailable from the restricted reviewer.
Do not infer net savings. The private report keeps the historical duplicates
scoped to their batch and leaves newer observations for operator review.

To inspect the pilot, use the supervisor root and report command above
with `--ledger "$root/pilot-ledger.json" --since 0`. Add `--publish` to
refresh `$root/report.json`. Check health, next due, gaps and daily calls.
Compare `progress.json` and the private batches under the signer directory
if no new report appears. Reuse the launchd instructions above from a
stable checkout to resume, setting `--size 2 --budget 3` to reproduce the
pilot limits. Pause with bootout before changing the checkout or signer.
Keep the ledger, reports and cache private and retire them with the grant.
