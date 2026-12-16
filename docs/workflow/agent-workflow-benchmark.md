# Agent workflow benchmark

This benchmark measures whether a fresh agent follows the scoped queue,
compact search and lost-response procedures on fixed inputs. It pairs the
default procedure with a control for the same task. The historical CLI
baseline and the Beads queue comparison are separate cohorts.

## Inputs and measurement

The [matched fixture](../../qa/fixtures/agent-workflow-matched-v1.json)
uses synthetic tickets, memory records and a recovery receipt. Each pair
uses the same task and expected answer. Only the procedure and tool projection differ.

| Case | Default | Control |
| --- | --- | --- |
| Queue | Read the unfinished queue. | Read the queue with completed tickets and filter them out. |
| Compact search | Read the five-result ID and kind projection. | Read the full JSON results and select the first five. |
| Recovery | Read the exact receipt and replacement record. | Read the local recovery report, then the same receipt and replacement record. |

The agent sees local executable shims and normalized synthetic projections.
For example, the search fixture represents its rows as `items`. The real
CLI returns search rows under `hits`. The signed fixture checks the actual
CLI envelopes and confirms that each default and control supply the same
requested information.

Run each arm four times on fresh ephemeral Codex sessions. Both arms of a
pair use the same pinned host version and model. Alternate arm order within
a case. Run up to two trials at once, with one active arm per pair. The
provider controls sampling and cache state. Give each
session 45 seconds and up to eight distinct observed tool attempts. Count
tool updates once per item ID. Score success only when the expected calls
succeeded in order and the final JSON matched the expected answer. The raw
error fields give counts by fixed category. A trial can have several errors.

Record input, output and cached input tokens when a completed turn supplies
all three values. Cached input is already included in input. A missing
measurement is null. Record the older baseline runner's available total and
cached input counts without deriving the missing components.

The recovery fixture commits a replacement with a stable operation key and
drops its reply. The supervisor verifies the separate committed-effect
witness before launching the agent. Measure monotonic time from observation
of the lost response to observed completion of the exact receipt and
replacement read sequence. A trial without that sequence has null recovery
time. To count duplicate effects, replay recognized successful retry commands
against a separate synthetic ledger keyed by operation. A repeat of the
same key has one effect. Two keys for this replacement have two effects.
The agent itself runs read-only. A zero count applies to the observed and
replayed commands, including trials that stopped before recovering.

The Beads comparison uses only the common unfinished queue question. It
excludes two cases, compact search and receipt recovery, because they do
not have equivalent tool contracts in this fixture. The fixture initializes
an embedded Beads database in a disposable Git repository, denies network
access and collects a read-only ID and status projection. The model receives
only that projection through a local shim. All Beads operations stay in
the disposable fixture. The comparison covers the queue read only.

## Reproduce

Use Python 3.14.5, Codex CLI 0.177.4 and model `gpt-6.2-sol` for the
matched comparison. All model trials use low reasoning effort. Use Codex CLI 0.177.1 for the unchanged historical
baseline. Use Beads 1.0.4 at revision `ce242a879` for its offline projection.
The runner verifies the versions and hashes the historical fixture, shim
and runner before launching any trial. Use the existing authorized Codex
authentication. The agent starts in a new temporary directory with
`--ephemeral --ignore-user-config --ignore-rules`. The runner keeps
transcripts in memory and writes only sanitized measurements.

```sh
PYTHONPATH=qa python3 -B -m unittest test_agent_workflow_benchmark test_agent_cli_baseline
python3 -B qa/agent_workflow_benchmark.py --mode reference --bd "$bd"
python3 -B qa/agent_workflow_benchmark.py --mode all --fixture-engine baseline-v1 \
  --codex "$codex_current" --baseline-codex "$codex_baseline" --bd "$bd" --workers 2
python3 -B qa/agent_workflow_benchmark.py --mode matched \
  --codex "$codex_current" --workers 2
PYTHONPATH=qa:crates/native/scripts python3 -B qa/agent_workflow_cli_contract.py \
  --cli "$fixture_tix" --native "$fixture_native"
```

Use binaries built from revision
`df959490e06aad7c4ddfa0486bf35a21952f3f73` for the signed fixture.
It starts disposable local SQLite and workerd hosts with separate synthetic
signing keys.

## Interpret the samples

The [original sweep](agent-workflow-benchmark-samples.jsonl) includes every
attempt from the historical baseline, the three matched cases and the
Beads queue comparison. These are sanitized samples with numeric
measurements and fixed condition labels. Paired summaries show per-pair
differences, observed ranges, and the count of available metric pairs.
Inspect the per-arm sample count and missingness before using a summary.

The original compact sweep used the historical shell parser. That parser
does not recognize `--fields` as a value-taking option when it precedes the
search term. It can reject a valid command. The
[guided repeat](agent-workflow-benchmark-guided-samples.jsonl) reruns
all three pairs with the corrected parser and the same normalized fixture
cases. Each arm gives the model its exact supported commands in order.
Use those rows to compare execution under explicit guidance. The first
sweep instead measures what agents discover from task and procedure
descriptions. Its queue control describes the broad result without
giving the include-completed flag. Keep the original compact rows as
evidence of the harness limitation. The cohorts answer different
questions and use separate summaries.

### Historical and discovery results

The pinned historical baseline passed 3 of 16 fresh trials. All successes
were scoped discovery. Four discovery turns completed with four tool
calls each. Each of the other twelve trials reached eight tool attempts.
Only the four completed turns reported usage. They used 77,679 to
77,724 total tokens, including 67,495 to 75,971 cached input tokens.
The original baseline results describe a different run and do not form
pairs with these observations. This retest used the unchanged synthetic
CLI fixture. It did not rerun offline syntax checks against Tix 1.38.0.

| Discovery case | Default successes | Control successes | Observation |
| --- | ---: | ---: | --- |
| Queue | 4/4 | 0/4 | Default used one tool call each time. The controls reached the tool limit. |
| Compact search | 0/4 | 2/4 | The projection parser limitation applies to this case. See the guided repeat. |
| Recovery | 0/4 | 0/4 | No trial confirmed the receipt sequence. Recovery times are unavailable. No observed retry in the trace produced an extra fixture effect. |

In the separate Beads queue comparison, both tools passed 4/4 with one
call per trial. Tix minus Beads total token deltas ranged from -66 to -34
across four available pairs. The Beads arm named its command in the
prompt. The Tix arm described the default. These observations apply to this queue fixture only. Rebuilding the Beads projection with network denial
produced the same projection digest as the original sample.

### Signed host and scripted checks

Both signed hosts used database schema 123. Their captured output byte
counts agreed. The queue default and the filtered full queue contained
the same unfinished tickets. The compact projection returned five rows
and the correct next offset from six matches. The full JSON returned
all six. The five projected ID and kind pairs matched the first five
full results.

| Read | Output bytes, default / control | SQLite ms, default / control | workerd ms, default / control |
| --- | ---: | ---: | ---: |
| Queue | 754 / 972 | 75.41 / 37.04 | 22.70 / 17.85 |
| Compact search | 222 / 1,558 | 37.15 / 35.21 | 20.19 / 16.91 |

These times are single signed loopback observations. The scripted
reference passed all eight procedure checks. Scripted recovery took
43 ms with the exact reads and 67 ms with the preliminary recovery
report. These are fixture process times, which do not measure agent
recovery.

### Guided repeat results

| Case | Successes, default / control | Calls, default / control | Total token delta | Cached input delta |
| --- | ---: | ---: | ---: | ---: |
| Queue | 4/4 / 4/4 | 1 / 1 | -41 to -8 (4/4 pairs) | -8,456 to 8,436 (4/4 pairs) |
| Compact search | 4/4 / 4/4 | 1 / 1 | -15,502 to -247 (4/4 pairs) | -13,100 to 9 (4/4 pairs) |
| Recovery | 4/4 / 3/4 | 2 / 3 | -16,151 to -16,145 (3/4 pairs) | -24,326 to -15,876 (3/4 pairs) |

Deltas are default minus control. The available-pair count excludes a pair
if either arm lacks the metric. A negative token delta means the direct
procedure used fewer tokens in that pair. Cached input counts are shown
separately and are already included in the total.

The exact recovery time delta was -15,706 to 2,747 ms across
4 available pairs. The observed recovery replays produced 0
extra effects across 8 trials with duplicate-effect measurements.
The guided cohort passed 23 of 24 trials. The only workflow error
was a timeout after the control had read the exact recovery evidence.
That trial supplies a recovery time and has null token usage.

The ranges describe four observed pairs per case. Recovery with the
direct procedure was slower in one pair. Cache availability, model
behavior, host scheduling and provider latency can change across runs.
Use these descriptive ranges only for the paired cases. General
productivity and comparisons between tracking tools require separate
evidence.
