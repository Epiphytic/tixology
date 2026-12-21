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
appointment. The same candidate is declined before each policy runs and
excluded from deadline counts. Both projects have a 150 minute cap. One
task exceeds a slot, another exceeds the budget and a work task has
priority 255. The baseline orders feasible tasks by priority and numeric
ID. All five objectives use the unmodified ranker. Completing the parent
makes the children eligible on the next turn.

| Policy | Missed deadlines | Project switches | Children unlocked | Children finished |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 118 | 121 | 0 | 0 |
| Income | 106 | 80 | 72 | 7 |
| Relief | 106 | 76 | 72 | 6 |
| Obligations | 106 | 83 | 72 | 6 |
| Strategy | 106 | 78 | 72 | 7 |
| Throughput | 106 | 79 | 72 | 6 |

The six runs took 24.69 ms in total. All respected the 30 declines,
the appointment, the spending cap and project limits. These are checks
on the fixture. All five objectives tied on missed deadlines and children
unlocked. Relief switched projects least on these synthetic inputs.
Only aggregate counts leave the evaluator.
