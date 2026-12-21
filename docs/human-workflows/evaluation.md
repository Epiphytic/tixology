# Personal estimates and affordability

Use one in-memory `Feedback` instance per unlocked profile. Store actual
minutes, energy consumed (negative for restoration), emotional cost and
reward separately from the original estimate and its confidence. Fewer
than three observations leave the estimate unchanged. Later medians are
suggestions with visible sample size and signed error in minutes. Repeated
deferral suggests a smaller step without changing scores. None of these
values is a diagnosis or a guaranteed duration.

Export observations only to the owner. Corrections replace the actuals,
leaving original estimates intact. Disabling learning prevents recording,
estimation from history and export. Use `clear()` to erase observations
and deferrals before re-enabling with defaults. The controller must also
erase any separately exported copies it controls.

Give `Budget` balances in minor units before the first event. Post each
shared commitment once using a stable receipt ID. Use a separate ID for
a correction. Record repeated commitments with a count up to 366 and
interval in milliseconds. Expand variable month lengths and time zones
before entry. Include only the person's verified share, keeping other
people's balances private. Track refunds and income separately. Only
settled credits count at or after posting. Future forecasts never fund
new spending. A missing currency balance blocks the proposal. There is
no exchange, payment or invoicing operation.

Ranked rows are alternatives. Pass the ledger to the ranker and as
`options.budget` to the session planner. Planning uses a private copy
to accumulate proposed outlays including fees, preserving the original
ledger. Positive costs require both a spending cap and a ledger.
Revalidate commitments before acceptance.

## Synthetic evaluation

Run `node clients/human/evaluation.mjs` and
`node --test clients/human/*.test.mjs`. Each of six policies sees 30
independent mornings, 24 candidates and six blocked dependents per day,
two projects and eight half-hour slots. One slot is a protected health
appointment, one recommendation is declined and a work task has priority
255. The baseline orders feasible tasks by priority and numeric ID.
Relief also protects the first home allocation. Time and funds are hard
limits in every policy.

| Policy | Missed deadlines | Project switches | Dependents unlocked |
| --- | ---: | ---: | ---: |
| Baseline | 127 | 98 | 0 |
| Income | 112 | 107 | 60 |
| Relief | 107 | 102 | 60 |
| Obligations | 113 | 109 | 66 |
| Strategy | 112 | 109 | 60 |
| Throughput | 112 | 107 | 60 |

The measured run took 19.72 ms for all six policies. All had 30 declines,
zero protected-time overlaps, zero unaffordable selections and no project
without work for a full morning. The baseline switched least. Relief missed
the fewest deadlines and obligations unlocked the most dependents. These
results depend on this synthetic mix. The throughput weighting did not
outperform obligations here. The evaluator emits only aggregate counts.
