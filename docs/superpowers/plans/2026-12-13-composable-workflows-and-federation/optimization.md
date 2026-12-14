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

On one local run, SQLite completed in 0.95 seconds and workerd in 1.64 seconds.
The native host lifecycle fixture used disposable homes and loopback model
providers. Codex 0.177.1 completed in 76.29 seconds and Claude Code 2.1.332
in 63.75 seconds. Both recorded an interrupted attempt and a restarted
attempt, joined both host trace IDs, detected injected cleanup failures,
counted one accepted replayed handoff and saw no journal from ordinary sessions.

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
