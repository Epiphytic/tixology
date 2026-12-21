# Rank a private working set

Call `rank(tasks, capacity, policy, now)` with authorized unfinished
occurrences, current private capacity and controller-qualified projects.
The policy maps each project to remaining usable minutes and a weight.
Subtract protected and contingency time before ranking. Omitted projects
are excluded. Use a larger weight for a protected allocation. At equal
weights an eligible assigned 255 precedes any derived graph score.

Within each tier, the score includes effective priority (falling back to
assigned priority or 10), a personal 0–10 goal rating, proximity to the
latest estimated start in hours, distinct downstream tasks, context and
effort. Goal keys are income, relief, obligations, strategy and throughput.
The last goal triples downstream credit. Pass `hard` and `soft` starts
in Unix milliseconds. Supply the controller's observed time. Count
authorized descendants once per candidate, capped at 100. An unavailable
prerequisite or uncertain read must never be marked eligible. Use
`depends` for the remaining readable hard prerequisites within a project.

Use minor units with an explicit matching currency. Omit cost only for
work known to require no expenditure. An unknown cost is represented by
null. A forecast cannot fund a commitment. Filter eligibility, capacity,
location, tools, interruptions, project time and spending before scoring.
Use outputs for private explanations only. No ranking result grants a
claim. Run `node --test clients/human/rank.test.mjs`.
