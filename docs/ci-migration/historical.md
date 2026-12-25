# GitHub Actions observations before cutover

MCI-03 historical lane, collected 2026-12-24 UTC. This sample contains the
30 latest main release runs and 30 latest phase PR runs through the creation
of release run 51505053660. It includes partial reruns and cancellations.
The PR sample represents phase checks, often just smoke. It cannot substitute
for the full matched replay in [the protocol](benchmark.md).

## Workflow elapsed seconds

Measure from GitHub creation through final attempt update, including gaps
between attempts. These are proxies. Event delivery, visible verdict,
publication and verified installation times are unknown unless separately
observed. Every outcome group is sparse.

| Lane and final outcome | Runs | Median | p95 | Max |
| --- | ---: | ---: | ---: | ---: |
| PR success | 24 | 82.5 | 839 | 936 |
| PR cancelled | 6 | 77 | 191 | 191 |
| Release success | 13 | 2997 | 8699 | 8699 |
| Release failure | 15 | 4791 | 7903 | 7903 |
| Release cancelled | 2 | 2706.5 | 3948 | 3948 |

There were 34 PR attempts (24 successes, eight cancellations, two failures)
and 43 release attempts (13 successes, two cancellations, 28 failures).
The observation tables retain all 1,092 job IDs. Partial
release retries carry forward 216 non-skipped results with new job IDs.
Exclude these from occupancy and start delays only after matching each
pre-attempt start to an earlier attempt in the same run with identical
stage, row, platform, interval and outcome. Stop on unmatched early starts.
Exclude 200 skips and 16 cancellations without a runner or steps from
duration estimates. These 16 include three reversed intervals and one
zero interval. The other twelve would add 27,738 release x64 seconds
and 71 PR ARM64 seconds. Keep the 12 cancellations with assigned runners
and steps. The cancellations table joins on run, attempt and job. It
records only whether the runner ID was positive and the step count.
Missing or contradictory evidence stops the report.
For start delays use positive-duration jobs only. No clock correction was
possible. Times are GitHub UTC at second resolution.

| Lane and pool | Union busy seconds | Job seconds | Peak overlap | Start delay n | Median | p95 | Max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| PR Linux ARM64 | 3444 | 3687 | 2 | 33 | 2 | 614 | 709 |
| Release Linux ARM64 | 82158 | 208183 | 4 | 178 | 2 | 644 | 1060 |
| Release Linux x64 | 176714 | 176714 | 1 | 285 | 1705 | 6134 | 7675 |
| Release macOS ARM64 | 19339 | 52360 | 4 | 164 | 456 | 820 | 1092 |

Overlap counts simultaneous GitHub job intervals. Pool capacity, utilization
fraction and eligibility-to-assignment delay remain unknown. Job creation
to start includes all unobserved delays. The organization runners endpoint
returned 403 and the repository runner listing was empty. GitHub timing
reported zero billable milliseconds for the 30 releases and no billable
entries for PRs. Repository billing covered shared Actions storage. See
restricted Tix comment 4086 for scope and totals. There is no attribution
to individual jobs, hardware rate, power meter or verified allocation
denominator. Both incremental and fully allocated costs remain unknown.

## Two release attempts

[51494735589](https://github.com/Epiphytic/tixology/actions/runs/51494735589)
ended cancelled after 3,948 seconds. Codex 0.178.0 qualification failed
after 149 seconds and unit-tests failed after 2,821 seconds. Eight jobs
were cancelled. Only job 159139324492 among them had a runner and steps.
No complete publication path exists. Between this and
the next sampled release the only workflow change added tmpfs options
for unit-tests. These observations alone do not establish causality.

[51505053660](https://github.com/Epiphytic/tixology/actions/runs/51505053660)
took 8,699 seconds. PR 746 merged at 03:59:03 UTC and GitHub reports
v1.50.0 published at 06:23:58 UTC, a separate 8,695-second interval.
At 6e62997b, release.yml requires select before checks, select and checks
before build, then select and build before publish. The nested phase and
release checks have no internal needs edges. The last finisher at each
barrier gives this observed path, with no retries in this run.

| Stage | Job | Seconds after preceding barrier until start | Job seconds |
| --- | --- | ---: | ---: |
| Select | 159172653026 | 3 | 61 |
| Linux x64 RDF preflight | 159173132798 | 7669 | 149 |
| Linux x64 build | 159234599155 | 17 | 650 |
| Publish | 159240144316 | 27 | 122 |

One further second elapsed until update. Other checks ran during the RDF
delay. Do not add their durations or attribute all 7,669 seconds to queueing.
Measure listener eligibility and capacity before deciding whether extra x64
slots would help. The path routine applies only to this verified DAG.
Partial reruns need retained producer links before causal reconstruction.

## Reproduction

Use Python 3.14.5, PyYAML 6.0.3 and gh 2.92.0. From the checkout root,
run the offline checks first. For a fresh capture use a new output directory.
The TSV manifests freeze run IDs and last observed attempt numbers. Later
reruns can change run-level timing. Retain the original observations.

~~~sh
# Requires TIXOLOGY_TEST_TIX_BIN or CARGO_TARGET_DIR (see README.md).
python3 -B -m unittest discover -s docs/ci-migration
tix ci migration report
shasum -a 256 docs/ci-migration/historical/*.csv
repo=repos/Epiphytic/tixology
cutoff='created=%3C%3D2026-12-24T03:59:06Z&per_page=30'
gh api "$repo/actions/workflows/release.yml/runs?branch=main&$cutoff" --jq '.workflow_runs[]|[.id,.run_attempt]|@tsv'
gh api "$repo/actions/workflows/phase-checks.yml/runs?event=pull_request&$cutoff" --jq '.workflow_runs[]|[.id,.run_attempt]|@tsv'
gh api "$repo/pulls/746" --jq .merged_at
gh api "$repo/releases/tags/v1.50.0" --jq .published_at
tix ci migration baseline-export --dest "$NEW_DIRECTORY"
git ls-tree 6e62997b .github/workflows .github/actions .github/scripts Cargo.lock
git diff d39cfb53 6e62997b -- .github/workflows
~~~

Each head SHA pins the Git source for replay including scripts, action
versions, matrix images and lockfiles. Resolve those objects before use.
Mutable package installs and actual runner versions were not captured.
The CSV files are source observations for the event sidecar. Run and
attempt identify the parent of each job. The row column is an allowlisted
matrix discriminator or other for unavailable or nonmatrix rows. Blank
billing fields mean absent or inapplicable. Billing is per run on the final
sampled attempt. Preserve source digests in any derived event records.

| CSV | SHA-256 |
| --- | --- |
| attempts | 8ccb4fe20a4bea2d7ae9d8ea2124011ebc342fa88d897ce8d112ce7e358f99f0 |
| cancellations | 84011f7b2bbce0aa10af4cb7f6162aca6a0a0d9c96c10adff86239a37d5ebe59 |
| jobs | bdbd48cb7e5661a898028113316942f27db2a59851b7ced1a219302a041c6b5f |

This capture performs read-only API requests. The isolated workload trials,
listener telemetry, rate ledger and verified-install observations are still
outstanding. No cutover decision follows from these historical results.
See [evidence.md](evidence.md) for the separate live v1.51.0 observations,
case-study runner telemetry, billing ledger, and toolchain pins.
