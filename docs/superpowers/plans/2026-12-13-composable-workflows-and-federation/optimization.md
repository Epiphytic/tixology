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
