# Estimate the latest useful start

Pass `latestStarts(tasks, intervals, now)` a complete projection of remaining
work. Use Unix milliseconds for the observation time, deadlines and
working intervals. Resolve time zones, recurring occurrences and protected
time first. Give each occurrence its own ID, remaining minutes, optional
elapsed wait after finishing, prerequisite IDs in `depends`, eligibility,
and any `soft` and `hard` deadlines. Intervals must be ordered and disjoint.
Supply the complete working horizon through the last deadline.

A forward pass estimates the earliest feasible finish. A backward pass
propagates each deadline to the prerequisites, taking the tightest bound
for shared work. Tasks can pause between shifts. Parallel branches can
run concurrently. This omits resource contention, so even a feasible
estimate needs a separate reservation check. An impossible hard date
means the supplied calendar and estimates cannot fit it.

Missing duration or dependency evidence produces an unknown estimate.
A null start also occurs when a deadline is absent or falls outside the
available working horizon. Check the unknown and impossible flags before
displaying an estimate. Recompute after revisions or availability changes.
No deadline authorizes blocked work.

Run `node --test clients/human/urgency.test.mjs`.
