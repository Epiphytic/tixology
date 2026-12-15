# Inspect stale assignments

Use a project administrator profile to inspect open tickets with current or
expired lease records in a phase. The preview workflow host must support
`POST /workflow/stale`. The command performs a signed read.

```sh
tix stale --phase release
tix stale --phase release --idle-seconds 1800 --retry-limit 4
```

The `stale-v1` JSON reports the observation time, applied thresholds, evidence
source, phase ID when applicable, and assignment results ordered by ticket ID,
stage and lease start. Times are Unix seconds. A result includes the lease
window, state, reason, most recent verified progress time, distinct retry
count, and any bounded wait deadline and reason. Output contains no actor IDs,
digests, ticket bodies, patches, review findings, paths or trace text. The phase
and tickets must be readable. Retired staged claims and completed tickets are
excluded. A phase with no matching leases returns an empty array.

The server uses signed lease fences and ordinary claim records, staged commit
heads, review receipts, and the scaler's persisted diff, test, checkpoint and
retry evidence. It keeps the original time for each evidence digest and
compares it with the current lease. Evidence before the lease or after the
observation time, repeated digests, and heartbeats do not advance progress.
The server cannot establish process activity or an in-flight test from a lease.
It reports unknown visibility when server evidence cannot settle the question.
For a live integration lease, the server can confirm expiry. It has no
verified in-flight progress or wait signal for that stage. The integration
proof completes the assignment and retires its lease. Use a trusted worker
snapshot when diagnosing an integration before that proof is recorded.

Use a normalized local snapshot to replay a worker observation with the same
classifier. Supply stable digests and times from verified receipts or trusted
supervisor observations. The caller vouches for the evidence in a replay.

```sh
tix stale --replay snapshot.json
tix stale --replay - --idle-seconds 1800 --worker-seconds 300 --wait-seconds 3600 <<'JSON'
{"now":2000,"active":[{"id":"ticket","stage":"build","start":1000,"expires":2400,"worker":{"state":"waiting","at":1200,"until":2300,"reason":"test"}}],"events":[]}
JSON
```

A snapshot contains `now`, an `active` array and an `events` array. Assignment
stages are `build`, `review`, and `integration`. A worker observation can be
`running` or `exited` with a timestamp, or `waiting` with a timestamp, a
deadline and a reason from `test`, `review`, and `backoff`. Omit the worker
when visibility is unavailable. Each event contains an assignment `id`,
`kind`, `digest`, `at`, and optional `stage` which defaults to `build`. Use
`diff`, `test`, `log`, `resolved`, `accepted`, `commit`, or `review` for
verified progress. Use the scaler's `review_retry` and `test_retry` kinds for
distinct retry attempts.

| State | Reason | Condition in precedence order |
| --- | --- | --- |
| `stale` | `lease_expired` | The claim expired. |
| `stale` | `worker_exited` | A fresh observation confirms the assigned worker exited. |
| `waiting` | `bounded_wait` | An observed wait is still within both its deadline and the configured cap. |
| `stale` | `retries_without_progress` | Distinct review or test retries reached the threshold within the idle window since the last verified progress. |
| `progress` | `verified_progress` | Verified progress is newer than the idle threshold. |
| `stale` | `no_verified_progress` | A freshly observed running worker has exceeded the idle threshold since its last progress or lease start. |
| `unknown` | `within_idle_threshold` or `worker_visibility_unknown` | The observed worker is still within the idle threshold, or evidence is missing or too old to determine its status. |

The default idle threshold is 900 seconds, worker visibility lasts 300 seconds,
a wait lasts at most 3600 seconds, and three distinct retries trigger a stale
assessment. Time thresholds accept 1 to 86,400 seconds and retry limits accept
1 to 64. Replay accepts up to 2 MiB with 512 assignments and 4,096 events.
For the live query, the assignment limit applies to readable tickets. The
server counts only evidence within the observed lease windows toward the
4,096-event limit. It returns 413 if either limit is exceeded.

The adaptive scaler defaults to 300-second stability and evidence windows for
admitting healthy capacity. Stale detection gives individual assignments more
time and accepts a supported wait even when the scaler sees an idle slot.
The scaler requires attributable cross-task interference to cut capacity on a
retry. Stale counts repeated, verified retries on the affected assignment.
A stale result can inform recovery triage. Change authority only through the
lease and recovery protocols.

## Verification

The signed scenario in `qa/workflow_scaling.py` checks that live stale reads
require the administrator, return no assignments before a claim, report
unknown visibility after a claim, and see the same verified progress as the
scaler. It passed against native SQLite and local workerd with the preview
workflow enabled. The Rust scheduling tests also feed the same trace to both
decisions and check the different expiry thresholds.

Nine invocations of a local macOS debug build used `tix stale --replay -`
with one running worker and eight recent test receipts per assignment. The
32-assignment, 256-event workload had a median of 10.63 ms. At 512 assignments
and 4,096 events the median was 22.38 ms. These timings include process launch,
JSON parsing and report writing. One additional event produced a limit error
with no report on standard output.
