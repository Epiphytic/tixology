# Measurement and workflow optimization

[Initiative plan](../2026-12-13-composable-workflows-and-federation.md) · Phases H and I · [Governance](delivery.md) · [Publication](registries.md)

## Establish a usable baseline

The [execution review](../../../../qa/phase-v-review.md) covers completed
work only. It cannot show how many attempts were abandoned. The CLI sample
has no reliable join to the reviewed builds. Do not infer per-model savings
from those figures.

Record a root task ID, workflow lock, phase, role, assignment generation,
attempt and operation ID across supervisor, host, provider and server receipts.
Include the host and model version when available. Track time spent waiting,
working, reviewing and recovering. Count failed starts, cancellations, holds,
unclaimed work, rejected transitions and cleanup failures. Deduplicate replayed
events by their accepted operation identity. Publish coverage and known losses
beside each estimate. Keep private prompts and source text out of aggregate
reports.

| Decision | Minimum useful evidence |
| --- | --- |
| Add capacity | Ready work by eligible role, admission limits, occupied slots with recent progress, queue age and resource pressure |
| Change model or skill | Comparable task classes, model and skill versions, costs, review outcomes, rework and later defects |
| Move a check earlier | Failures unique to that check, detection time, reruns and extra cost on passing work |
| Change session reset | Checkpoint completeness, repeated discovery, same-ticket retries, cross-ticket isolation results and token use |
| Change ticket decomposition | Created and completed tix by root, duplicated findings, child depth, blocked time and final delivery |

Show the denominator, observation window, missing values and exclusions.
Separate active work from a lease that only renews. Treat unreported costs
as unknown. Include the optimizer's own token, compute and reviewer cost.

### Join observed attempts

Create a private directory outside the checkout for the optional supervisor
journal. Set `TIXOLOGY_ATTEMPT_JOURNAL` to its absolute path and
`TIXOLOGY_ATTEMPT_LOCK` to the digest returned by the existing lock verifier.
Each managed attempt records preparation and observed exit. The same attempt
identifier becomes the host trace run ID. The launcher removes both journal
selectors before model execution. The journal is a local observation from
the supervisor account. A process with the same UID can alter its contents.
Use authenticated server readback for accepted operations.

```sh
mkdir -m 700 "$JOURNAL"
tix workflow catalog verify "$COMPOSITION" "$LOCK" > "$VERIFIED_LOCK"
tix trace export --include-private > "$TRACE"
python3 -B integrations/agent-turn/scripts/attempt_telemetry.py \
  --scope "$ASSIGNMENT" --verified-lock "$VERIFIED_LOCK" \
  --supervisor "$JOURNAL/$ATTEMPT.jsonl" --trace "$TRACE" \
  --server "$SERVER_RECEIPT" --provider "$PROVIDER_REPORT"
```

Keep input files private and outside Git. The assignment document contains
`project`, `root_task`, `ticket`, `phase`, `role`, `revision`, `generation`,
`claim_id`, `workflow_digest`, `lock_digest` and `operation_ids`. Use the
verified local lock and current signed binding to fill those fields. A managed
workflow stage also supplies `workflow_lease_generation` and
`workflow_lease_event_id`. A standalone claim can set `workflow_digest` to
null. Repeat `--supervisor`, `--server`, and `--provider` for additional files
from that same assignment. Server inputs can be the public `claim-exact`
output, an exact signed detached release receipt or an exact staged dispatch
receipt. Repeated replies count once. Conflicting evidence is reported as a
gap. The optional E2 `assignment` object contains `generation` and
`lock_digest`, carries no execution authority, and leaves provider cache
and policy decisions unchanged. Admitted E2 operation IDs can be readable
strings such as `pr-369-smoke`.

Use `--usage "$ATTEMPT" "$NATIVE_JSONL"` with a one-session native capture.
The capture supplies a terminal usage record and a session identifier matching
the validated host trace. Codex reports input tokens inclusive of cache reads.
Claude reports uncached input and cache reads and creation separately.
Check `input_basis` before aggregating. Missing usage, unfinished attempts,
unavailable trace data and historical records without exact attribution leave
gaps. An observed process interval includes startup and idle time and cannot
measure useful work by itself. The report excludes prompts, commands, artifact
text, provider response bytes, signer, account, paths and lease tokens.

The mixed-source qualification uses an exact signed claim and replay, the
local composition verifier, the CLI trace ring, and the E2 evaluator with one
advisory provider operation plus a cache hit. Run it with prebuilt binaries
and the prebuilt local Worker bundle.

```sh
PYTHONPATH=crates/native/scripts python3 -B qa/assignment_telemetry_hosts.py \
  --cli "$CLI" --native "$NATIVE" --signer "$SIGNER"
```

The initial H1 qualification took 0.95 seconds on SQLite and 1.64 seconds on
workerd. The final H1 run took 1.11 and 1.83 seconds. The native lifecycle
fixture uses disposable homes and loopback model providers. The initial native
run took 76.29 seconds on Codex 0.177.1 and 63.75 seconds on Claude Code
2.1.332. The final H1 run took 30.43 and 24.55 seconds. Both hosts recorded
an interrupted attempt and a restarted attempt, joined both host trace IDs,
detected injected cleanup failures, counted one accepted replayed handoff
and saw no journal from ordinary sessions. These are elapsed fixture times.

### Reconcile a pinned cohort

Keep the cohort roster and raw reports private. Record an explicit observation
window before looking at results. Include every eligible assignment in the
roster, including unclaimed work and assignments with missing reports. Each
roster row uses the H1 `scope`, optionally carries the exact H1 `report` and
records `queued_ms` from the first observed queue entry for that assignment.
Set `disposition` to `unclaimed`
only when the source verifies that it was unclaimed. Each `measures` entry
names an observed attempt and supplies optional `useful_intervals_ms` and costs
from independent evidence. The `optimizer` roster names each optimization
operation, its `observed_ms`, and any observed `cost` or token charges. A missing
measure stays unknown. Optimizer token charges use normalized total input
and output tokens. The fixture shows the private input shape using invented
values. [Assignment baseline fixture](../../../../qa/fixtures/assignment-baseline.json)

```sh
python3 -B qa/telemetry_baseline.py qa/fixtures/assignment-baseline.json
python3 -B qa/test_telemetry_baseline.py
```

The aggregate contains no assignment identifiers or source text. For each
measure it gives a denominator, observed count, unknown count and observed
subtotal. The subtotal is null when no observation exists. Waiting comes
from the queue timestamp and first observed attempt inside the window. A
supervisor interval includes startup, activity and cleanup. Useful work comes
from the union of explicit in-attempt intervals. An explicit empty interval
list records observed idle time. An abandoned start is an observed failure,
cancellation or failed start. Unknown and unconfirmed outcomes remain in the
denominator. Attempts that start within the window can include a known outcome
observed after the window, while their duration and costs stay unknown. Starts
outside the window are counted separately. Check `cohort.missing_reports`
before interpreting attempt coverage. An assignment with no report cannot
contribute starts or outcomes. H1 server totals and gap observations
use the assignment roster across each supplied report's lifetime. The H1
reports carry no timestamps for those counts. An absent gap counter stays
unknown. Trace ring loss counters can be shared by multiple assignments.
The report records their coverage and leaves cohort-wide drop and eviction
counts unknown.

Codex input is inclusive of cache reads. Claude input is normalized by adding
uncached input, reads and cache creation only when all three counters are
available. Output can remain measurable when normalized input is unknown.
Record spending in integer micro-US dollars and compute and reviewer time in
milliseconds. Reviewer measurements in the review subtotal also appear in
all-attempt cost. Optimizer costs have a separate roster and denominator.

Hand reconciliation of the synthetic 1000–2000 ms window gives the following
counts. The build row has two supervisor attempts and one cancellation, while
the review row has one normally ended attempt. The other two roster entries
have no H1 report. One is explicitly unclaimed.

| Measure | Calculation | Observed / denominator |
| --- | --- | ---: |
| Queue wait | (1100 − 1000) + (1300 − 1100) = 300 ms | 2 / 4 assignments |
| Supervisor interval | 200 + 40 + 150 = 390 ms | 3 / 3 attempts |
| Useful work | 50 + 35 = 85 ms | 2 / 3 attempts |
| Tokens | 20 + (10 + 2 + 3) = 35 input and 5 + 4 = 9 output | 2 / 3 attempts |
| Review cost | 200 micro-US dollars and 35 reviewer ms | 1 / 1 review attempt |
| Optimizer cost | 50 micro-US dollars and 80 compute ms | 1 / 2 optimizer operations |
| Server receipts | 2 accepted operations and 1 replay | 2 / 4 assignments |

In the historical B3, E3, F1, C1 and F2 sample, five runs returned zero trace
events. Lifecycle, usage, waiting and cost for those runs remain unknown.
The missing traces provide no estimate of event loss or savings. The five
historical runs are separate from the synthetic attempt and cost denominators.

One local Python timing measured JSON decoding and aggregation at 0.12 ms
for the four-assignment fixture. Repeating its four roster rows with distinct
ticket, generation and attempt identifiers took 11.63 ms for 1,000 assignments
and 45.07 ms for 4,000. Those inputs were 1.07 MB and 4.26 MB. The measurements
exclude CLI startup and disk I/O. The CLI bounds each input at 16 MiB.

## Track sustained gains

Use the [scoring modes](delivery.md) for adoption decisions. Pin the baseline
and trial cohort before each experiment. Report absolute quality, change,
regressions by dimension and uncertainty. Keep failed and abandoned attempts
in the report. Never infer an improvement from a missing measurement.

A project can enable a quality ratchet for a specific scope and policy.
Initialize its minimum from an approved baseline. Set a target and a
stabilization window. For example, use the last five distinct accepted
revisions measured with the same rubric. After a full window, take the
lowest score in the window, cap it at the target and raise the minimum only
if that value is higher. A single high measurement cannot raise the minimum.

For a minimum of 5.2 and a target of 8.0, the sequence 5.4, 5.6, 9.0, 5.5
and 5.7 raises the minimum to 5.4. Record the revision IDs and the old and
new minimum in one receipt. Replaying a receipt cannot advance the window.
Serialize updates per scope. Recheck a pending decision if the minimum
changes before execution.

Test partial windows, duplicate receipts, outliers, missing inputs, a changed
provider and the target cap. A change in measurement method requires a new
comparable series. Keep the last approved minimum until governance authorizes
a replacement. The optimizer may propose a new rule but cannot lower the
minimum itself.

### Replay the ratchet

The Rust evaluator recomputes each authenticated F1 passing quality decision.
It groups accepted revisions by scope, workflow and policy, rubric, provider,
the actual fallback providers, and measurement plan. Passing evidence under
a new method starts a fresh window while retaining the active floor. F1 scores
are exact fractions expressed in hundredths on the 0 to 10 scale. The
ratchet rounds a fractional score down to the nearest representable hundredth
before it becomes an enforceable threshold. F1's configured
`Ratcheting.confirmed_minimum` remains part of the reviewed policy and its
digest. Automatic advancement updates the separate ratchet state.

An existing revision returns its original receipt only for the same decision,
series and accepted timestamp. A previously accepted decision cannot be
relabeled as a new revision. A state carries at most 4,096 accepted revisions
and a window of 2 through 64. Reaching either the configured target or the
storage limit never lowers the active floor. The host must persist the new
receipt and its chained checkpoint in one serialized update per scope.
Restart takes the ordered authenticated acceptance inputs, exact retained
receipts, a fixed observation clock and the independently retained checkpoint.
A missing tail, altered receipt or mismatched head makes recovery fail.

At execution, a policy with an enabled ratchet uses
`check_execution_with_ratchet` under the same host serialization boundary as
the effect. A changed floor, scope or active policy invalidates the pending
pin and requires a fresh pin and gate check. The effective floor is the
maximum of the pinned policy, active policy and ratchet floor. When the
ratchet controls, gate requirements identify its scope and the receipt
version that established the floor. These functions provide the replay and
execution contract for a caller with an authenticated policy store. They do
not install a scheduler or enable ratcheting in a deployed host.

```sh
make ratchet
CARGO_PROFILE_DEV_DEBUG=0 cargo test --locked --manifest-path crates/workflow/Cargo.toml \
  --test ratchet bounded_log_fails_closed_at_capacity_and_returns_existing_receipt -- --nocapture
```

The bounded-log trial accepts 4,096 distinct F1 observations with a rolling
window of 64 and checks overflow and exact replay at capacity. One local
unoptimized run took about 0.42 seconds. The existing release Lean test suite
compiles the monotonicity, target, outlier, duplicate and series-reset proofs,
checks their axioms and replays the kernel over the qualification proof. The
differential test compares 90 ordered Rust and Lean observations at the same
fixed clock. The Lean model takes authenticated observation values as inputs.
The Rust tests cover receipt digests, fractional scores, scope concurrency,
restart checkpoints and the F2 execution entry point.

## Operate the optional optimizer

Start in observe mode. The project selects quality floors and priorities for
throughput, reliability, cost, latency, maintainability and human intervention.

1. Identify a repeated pattern above the configured sample threshold.
   Group comparable work. Attach counterexamples and sources of uncertainty.
2. Recommend one change. State a hypothesis, baseline, expected effect,
   maximum cost, stopping rule and rollback condition. Deduplicate against
   existing recommendations and enforce a proposal cap and cooldown.
3. Simulate with a fixed event log, explicit clock and candidate lock.
   Compare eligible transitions, queue decisions and budget use. A replay
   cannot predict how an unobserved model response would affect quality.
4. With explicit authorization, run a limited trial. Predeclare the sample,
   comparison group and safety limits. Stop on breached quality, cost or
   reliability limits. Restore the prior lock and preserve negative results.
5. Submit a governance proposal with the measured change and uncertainty.
   An independent authority decides. Continue monitoring after activation.

For a first trial, test whether an existing formatting check before review
reduces rework. Compare review cycles and end-to-end cost, including extra
checks on successful changes. Require unchanged mandatory gates. Repeat
with a fixture that drops usage records. The optimizer must report insufficient
evidence instead of claiming savings.

The optimizer cannot approve its own proposals, change its evaluation criteria
or publish project data. Record the hypothesis, capability, original decision,
evidence and subsequent reversals in the local graph. Prepare a separate
publication candidate only when the project opts in.

### Rehearse earlier formatting

The [trial plan](../../../../qa/fixtures/formatting-trial.json) fixes 12 paired
Rust samples, the observation window, the cost model and the stop rules.
Each arm has six initially clean samples and six initially misformatted
samples. Both arms use the same final Rust formatter and Rust tests. The
candidate also runs the formatter before review. The [trial](../../../../qa/formatting_trial.py)
uses actual local `rustfmt` and `rustc` to check the fixture inputs.

```sh
python3 -B qa/formatting_trial.py --scenario normal
python3 -B qa/formatting_trial.py --scenario drop-usage
python3 -B qa/test_formatting_trial.py
```

The report uses the fixed clock and modeled event charges. H2 summarizes
the modeled review, repair and checking attempts. It also gives the
separate optimizer and optimizer review charges. Check the observed and unknown denominators for each measure.
Observed modeled values are available fixture values. The report gives
zero host-observed attempts. It gives no measurement of real usage, cost or
savings. The machine reports the actual final gate results for the fixture.

The clean cohort pays for every early check. Both arms count each
formatting repair. The trial also counts review cycles after a repair.
The high-overhead case keeps the modeled cost increase, even when review
cycles decrease. Dropping a usage record gives insufficient evidence and
suppresses the comparison. A cost cap or failed mandatory gate stops the
trial. The report retains completed and partial work. The active fixture
lock returns to the prior digest after each run.

The aggregate report includes the plan and H2 digests, observation window,
method, tool versions, limitations, uncertainty, gate results and lock
digests. It contains no private roster, source text, operation keys or
attempt identifiers. Use only this projection for publication review.
Evaluate each cell against the publication privacy policy.

A favorable modeled result permits simulated review only. The independent
fixture signer approves the exact aggregate and candidate lock. A changed report or a
decision outside the exact approval scope cannot approve it. Hold the prior lock after
the rehearsal. The approval receipt gives no authority to change a live
workflow.
