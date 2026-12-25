# Release comparison protocol (MCI-02, version 1)

Freeze this design before MCI-03. Developer wait is primary. Compare the
same change from PR event to visible verdict and from merge to public
release and to independently verified installation. Keep historical,
shadow and real observations in separate tables.

## Append-only observation schema

Use UTF-8 JSON Lines, one object per event. This sidecar references
[check v1](../checks/v1.schema.json) without changing its signed payload.
All fields are required. Encode unavailable observations as null with a
nonempty gap reason. Do not invent timestamps for missing transitions.

| Fields | Type and meaning |
| --- | --- |
| version, system, lane | integer 1, github or tix, historical or shadow or live |
| pair, scenario, repository, head, tree, plan_sha256 | strings identifying matched input, workload and exact source and plan digests. Preserve both systems' plan hashes in the pair manifest |
| run, attempt, job, row, event_id | strings except positive integer attempt. GitHub workflow run ID, run_attempt, job ID and canonical sorted matrix JSON string. Tix request_id, attempt ordinal, assignment ID and matching row. Use empty job and row for run events |
| ticket, revision, receipt | Tix request ticket string, integer revision and verified receipt digest, null if inapplicable |
| event, parents, outcome | event name below, array of predecessor event IDs scoped to system and run, pending/success/failure/skipped/cancelled |
| utc, monotonic_ns, clock, offset_ms, error_ms | RFC3339 UTC string, integer monotonic sample, pseudonymous clock ID, signed clock-minus-reference offset and nonnegative uncertainty in milliseconds |
| pool, platform, image, cache, load, concurrency | anonymous pool class, OS/arch, digest, cold/warm, idle/saturated, positive integer concurrent workflows |
| evidence, gap | sanitized source locator plus digest string and nullable missing-data reason |

Deduplicate by (system, run, attempt, event_id). Reject conflicting
duplicates, cycles or dangling edges. Preserve failed attempts, cancelled
assignments and partial reruns. Connect retained results to their actual
producer. Never include raw tokens, user names, private logs or signing
identities. Keep manifests and sanitized source exports hash-addressed.

Record trigger (PR head delivery or merge), enqueue, eligible, assigned,
started, finished, checks_complete, verdict, build_start, build_end,
sign_start, sign_end, publish_start, published, install_start and
verified_install. Also record failure, cancellation, retry and terminal
events. GitHub sources include PR and merge events, run attempts, jobs,
steps, runner listener allocation, Checks API and release visibility.
Tix uses signed request, dependency resolution, listener reservation,
runner telemetry, receipts and verdict acknowledgement. In both lanes
probe release visibility every five seconds from the same region and start
a clean install immediately. End after provenance, expected tag and both
installed command versions verify outside checkout. Include polling error.

## Attribution

Synchronize to the same UTC reference before and after each attempt.
Subtract measured offset and bound by half round-trip plus drift and
timestamp resolution. Use monotonic differences on a single clock.
Flag ambiguous order and exclude unresolved intervals from stage estimates,
reporting counts and bounds. A job creation timestamp alone cannot establish
eligibility. Report combined wait if assignment telemetry is unavailable.

Compute wall seconds from trigger to each endpoint, including retries.
For each job partition trigger to enqueue as dispatch, enqueue to eligible
as dependency/policy wait, eligible to assigned as runner queue, assigned
to started as startup and started to finished as execution. Break out
build, sign and publish within execution. Report retries including backoff
as a separate overlay. Walk backwards from each endpoint through the latest
finishing causal predecessor, breaking ties by event ID. Charge only the
uncovered suffix after that predecessor, splitting at stage boundaries.
Label unexplained gaps explicitly. Union overlapping intervals on this path.
Never add sibling durations to wall time. Separately sum runner occupancy
across slots and divide by available slot seconds for utilization.

## Replay and decision rule

1. Freeze the input manifest with exact PR base/head, release notes commit,
   dependency locks, workflow and tool versions, workload hashes, machine
   classes, digests, rates, endpoint types and expected outcomes. Include
   runs 51494735589 and 51505053660 as historical case studies. Collect the
   latest 30 main release runs before the pin, all attempts regardless of
   outcome. Report unavailable runs.
2. Replay a full phase PR and a four-target release with plugin per pair.
   Use one epiphytic-ci Linux X64 bel-ci slot, one Linux ARM64 laptop-ci
   slot and one macOS ARM64 laptop-ci slot for both lanes. Serialize lanes,
   alternating GitHub first on odd pairs. Use an empty isolated cache for
   cold and a cloned successful identical prewarm for warm. Use distinct PR
   numbers and release SHAs with identical trees across independent trials
   to avoid cancellation and deduplication. Match exact SHAs within a pair.
   Idle starts
   with free slots and one workflow. Saturated starts
   one independent 60-second CPU fixture on each slot, outside measured
   concurrency groups. Submit one measured workflow when all three report
   running within one second. Let fixtures finish, verify teardown and
   drain between trials. Invalidate unmatched starts. Record utilization.
   Compare production-capacity historical traces separately.
3. Cap replay at 120 elapsed hours and the approved spend limit, whichever
   comes first. Run 51505053660 used about 8,668 Linux ARM64 job
   seconds (sum of attempt 1 job end minus start by platform). Allow about
   58 slot hours for 24 full release runs before overhead. Schedule three
   matched full pairs per workload per cache/load cell (24 pairs total),
   interleaving cells in round-robin order. Also run 100 pairs per cell
   of a five-second offline fixture on each pool concurrently to estimate
   dispatch tails independently. Stop at budget even on incomplete cells.
   Retain failures. Rehearse fork, failed check, cancellation, stale head,
   duplicate, retry and interrupted publish five times each separately
   using fixture inputs.
   Use disposable registries, test identities and isolated release endpoints.
   Only the authoritative system writes live assets. Never mix simulated
   publication with live measurements.
4. Report per cell attempts, successes, retries, cancellations, censored
   waits, throughput per hour, reliability, queue by pool, critical path,
   median, nearest-rank p95 and max. Report paired Tix minus GitHub seconds
   and percent relative to GitHub (unknown at zero). Resample whole pairs
   10,000 times with replacement using seed 1500 for percentile 95% intervals
   on differences and ratios of summary statistics. Label cells
   below 30 pairs sparse. Report full-run p95 as
   descriptive only. Withhold a pass below three complete full pairs or
   100 fixture pairs per cell. Report failures independently of
   complete-pair latencies.
5. Require exact verdict, artifact, access, signature and trigger parity,
   no duplicate writes, no lower success rate and no unresolved evidence
   gaps. For each endpoint and cell require upper 95% bounds on full-run
   median ratios at most 1.05 and fixture trigger-to-start p95 ratios at
   most 1.10 per pool. Sparse bootstrap bounds cannot establish tail parity.
   Require reviewed acceptance of residual uncertainty before cutover. Require both cost ratios
   per successful release at most 1.10. Undefined ratios require review.
   Freeze cutover on any miss pending correction or explicit reviewed
   exception. These are proposed migration gates, independent of live policy.

## Cost ledger

Join records by system, run, attempt and job. Record resource class, unit,
quantity, rate, currency, rate date, invoice or meter reference, allocation
period, CAD FX rate and source, estimate flag and uncertainty range.
Capture incremental power, cloud compute and disks, storage byte-hours,
transfer, Actions billed minutes and model tokens. Apply billed rounding,
credits and included quotas once. Reconcile delayed exports with invoices.
Exclude duplicate meters and separate background load.

Incremental CAD equals the sum of marginal quantities times effective
rates times FX. Fully allocated CAD adds each pool's monthly hardware
depreciation, maintenance, base power, reserved capacity and subscription
fees times attempt slot seconds divided by all occupied pool slot seconds
for that month. This distributes idle cost. Report unused pools separately.
Avoid charging reserved capacity twice. Show low/high sensitivity for
estimated lifetimes, utilization and prices. Missing rates or quantities
make totals unknown. Show known subtotals. Divide each total by all attempts
and separately by verified successes, keeping failed and retry spend in
both numerators. Report zero successes as undefined.

## Shadow listener sampling

Run the trusted listener with `--shadow-timing` only in the shadow lane.
The serial slot appends two private mode 0600 files in its state directory.
Each file stops accepting rows at 64 MiB. Rotate both while the listener is stopped. Keep the raw files
restricted and join them to the pair manifest before reporting.

* `shadow-events.jsonl` records a successful local reservation as
  `assigned`, dispatch into the command or review runner as `started`,
  and its return or exception as `finished`. Dispatch includes preparation
  and can end before container creation. The outcome describes the runner
  alone. Verify the signed verdict separately. Join upstream eligibility,
  guest start, calibrated clock data and verified receipts independently.
  Exclude uncalibrated intervals from cross-host comparisons.
* `shadow-costs.jsonl` uses the same system, run, attempt and job keys.
  The listener meter estimates slot seconds from reservation acknowledgement
  through release and journal cleanup. The period gives UTC endpoints.
  Missing endpoints or wall and monotonic durations differing by more than
  100 ms leave quantity unknown. Supply billing data separately.

Both files are unsigned and optional. Writes happen after the attempt while
holding the slot lock and may delay the next poll. A hard stop can lose
samples. Recovery never reconstructs them. Treat malformed or missing rows
as gaps and reconcile against the assignment inventory before analysis.

### Reconcile one shadow trial offline

Freeze an independent inventory of **claimed** assignments from the trusted
scheduler for one project, trial and listener. Preserve the SHA-256 of the
exact JSONL bytes in the trial manifest before collecting listener logs.
Do not generate the inventory from the logs. Use one object per claim,
including failed attempts, retries and claims lost during restart.

* Copy `request_id` to `run` and copy `repository`, `head`, `tree`,
  `plan_sha256`, `ticket` and `revision` from the request.
* Copy the offer's positive integer `attempt`, the assignment's `run` to
  `job`, and `platform` and `image` from its binding. Omit signing data.

Stop sampling and copy the two JSONL files into a private snapshot directory.
Use an empty file for a completely missing stream and record the loss in the
manifest. Each file, including the inventory, is limited to 64 MiB.
Run the manual checks from the repository root.

~~~sh
python3 -B -m unittest discover -s docs/ci-migration -p test_observations.py
tix ci migration observations "$INVENTORY" "$SNAPSHOT" "$INVENTORY_SHA256"
~~~

The command rejects empty inventories and repeated assignment keys.
It collapses equivalent rows per (run, attempt, job, event) and one cost
per (run, attempt, job). Conflicts invalidate the whole attempt. Inspect
malformed and unmatched row counts separately before using any aggregate.
Expected attempts partition into missing, invalid, partial and complete
event chains. A valid prefix counts as partial. Only complete chains
contribute runner outcomes and summed reservation-to-runner and runner
seconds. These are local monotonic samples with a 100 ms wall clock
consistency check. They do not measure eligibility, remote queue time,
end-to-end latency or trusted verdicts.

Slot seconds are a separate subtotal. Costs bind only by assignment key,
with the meter and period checked against any available events. A partial
chain can still have measured occupancy. Unknown slots count attempts
without usable quantity, including invalid attempts. Never extrapolate
from the subtotal to a full trial or infer zero cost from absent samples.

### Export the scheduler inventory

Use a trusted checkout and a configured read-only Tix profile. Quiesce the
trial first. Restrict the trial to one project, one request and one eligible
listener across the entire trial, including retries and restarts. The API
does not identify the listener in this export. If other listeners could have
claimed the work, do not attribute the result to a particular listener.

~~~sh
tix ci migration claims-freeze --project "$PROJECT" --ticket "$TICKET" --request "$REQUEST" --output "$INVENTORY"
~~~

Supply the full request ID and a new output path inside a private directory.
The command reads the immutable request and plan, walks every page of
attempts and checks that dispatch claim IDs stayed stable. It prints the inventory
SHA-256 after writing a mode 0600 file. Record that digest independently in
the trial manifest. Run the reconciliation command above with the recorded
digest and a snapshot covering the same request.

The paginated attempts API returns integer `listener_claimed` from assignment
existence. A manual attempt, an older server without this field, a missing
retry, a leased or running check, a changed claim or an empty inventory stops export. Never filter
out failures to get a successful export. A queued check without an attempt
does not count as a reservation. This snapshot covers attempts through the
last read. Repeat with a new output path if the trial resumes. Continue to
verify receipts separately.

To exercise retries across pages, multi-platform routing, capacity limits,
and queue telemetry on disposable SQLite and local workerd, run the host
harness from the repository root with the QA toolchain installed.

~~~sh
python3 -BS qa/ticket_ci_hosts.py
~~~
