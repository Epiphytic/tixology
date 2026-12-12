# Phase V execution review

## Reviewed builds on 12 December 2026

The supervisor matched 62 saved closeouts against signed Tix readbacks
from 07:33 to 22:36 UTC. All 807 transitions belong to one workflow
revision. Every ticket started once. The sample includes completed tickets
only. It cannot establish the rate of abandoned or unobserved attempts.

The 61 ordinary histories had 13 transitions each. One integration lease
expired after a merge while publication was pending. A successor recorded
that merge in a 14-transition history. The build never restarted. Keep the
new order used from PR 343 onward. Verify the merge tree and record the
merge before starting publication.

Times are elapsed seconds. Each percentile uses the nearest rank.
Ready begins at enrollment. Earlier planning time is unknown. The build
window includes testing, review and waits before submission. Neither
active engineering time nor total queue time can be isolated.

| Interval | Count | Median | p95 |
| --- | ---: | ---: | ---: |
| claim_to_close | 62 | 844.010 | 1484.717 |
| claim_to_start | 62 | 3.340 | 7.990 |
| ready_to_claim | 62 | 1.412 | 16.395 |
| start_to_submit | 62 | 670.197 | 1460.465 |
| submit_to_close | 62 | 24.982 | 244.064 |

Claim to close by task prefix gives a limited view of the work mix.
A prefix cannot establish a formal project phase. Single observations
show the observed duration only.

| Prefix | Count | Median | p95 |
| --- | ---: | ---: | ---: |
| p9l- | 1 | 979.433 | 979.433 |
| phase-j- | 9 | 623.942 | 925.449 |
| pool- | 1 | 683.225 | 683.225 |
| q18- | 9 | 903.441 | 1379.349 |
| rdf- | 2 | 707.163 | 768.498 |
| rdf-e1- | 6 | 941.291 | 1261.320 |
| repository- | 25 | 990.868 | 1565.716 |
| schema-v1- | 6 | 612.372 | 975.400 |
| signing- | 1 | 829.671 | 829.671 |
| workflow- | 2 | 441.698 | 542.546 |

## CLI sample and coverage gaps

The separate checkout report covers 22:27:09 to 22:38:28 UTC. It retained
4,081 events and counted 774 invocations. Of these, 742 succeeded, 30
failed and two lacked finishes. Four starts were missing. The report
recorded zero invocation retries and no retry among 1,069 HTTP attempts.
There were 1,054 HTTP successes and 15 not-found responses. The request
command accounted for 204 invocations. Three ordinary claim attempts
completed. No defensible join connects those to the 62 reviewed builds.

All 774 host labels were unknown and all phase labels were absent.
The store reported 3,891 known drops and 4,373,065 evictions. These
cumulative counters do not measure loss during the sample alone.
Capture remained enabled with limits of 14 days, 64 MiB and 4,096 records.
No prompt or handoff events survived in this window. Prompt delivery,
repeated context, per-host retry rates, complete phase 0 through J
coverage and overhead relative to phase P remain unmeasured.
Timing a normal build cannot substitute for the paired on/off experiment
in `qa/trace_cost.py`.

## Priorities

1. Workflow maintainers should keep integration recording ahead of
   publication. Remeasure successor claims and duplicate starts per
   100 closeouts. The observed counts were one and zero per 62.
2. CLI maintainers should retain bounded aggregate counters across
   eviction. Remeasure covered hours and incomplete invocations per
   1,000 calls without extending private prompt retention.
3. Plugin maintainers should add coverage checks for the host and
   phase labels at launch. Remeasure the share of missing labels
   and independently confirmed prompt deliveries.

## Reproduction

Run `python3 -B qa/test_phase_v_report.py` and then
`python3 -B qa/phase_v_report.py INPUT` against the retained, restricted
input directory. Save the aggregate `tix trace report` as
`trace-summary.json`. Each `workflow-*.json` contains one ordered Tix
receipt array projected onto the eight fields in `FIELDS`. Use the
signed workflow read endpoint and match its closeout event to the
saved receipt before projection. The tool validates structure and
chronology. Signature verification belongs to collection.

The input digest was `8057a41b21ab46803b9bbdc2d732ad05638f3b7318201273d3034fadc8c8907c`.
Two runs at the same revision produced identical output. Keep private
trace contents and raw identities outside the shared report.
