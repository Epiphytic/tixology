# Live release evidence, runner telemetry, billing, and toolchain pins

MCI-03 supplementary evidence, collected 2026-12-24 UTC. This directory keeps
live release observations, case-study runner telemetry, billing exports, and
toolchain pins separate from the frozen 60-run historical tables in
[historical.md](historical.md). These records do not replace the isolated
paired replay in [benchmark.md](benchmark.md).

## Scope and separation

The files under `docs/ci-migration/evidence/` contain sanitized records only.
They omit runner names, hostnames, emails, tokens, and private account
identifiers. Every unavailable measurement stays `null` or empty with an
explicit gap reason.

## Case-study runner telemetry

`evidence/case_study_telemetry.csv` records 20 supervisor admission and
retirement rows from attempt 1 of runs
[51494735589](https://github.com/Epiphytic/tixology/actions/runs/51494735589)
(7 rows) and
[51505053660](https://github.com/Epiphytic/tixology/actions/runs/51505053660)
(13 rows). Joining these 20 job IDs to `historical/jobs.csv` gives 9 Linux
ARM64 jobs and 11 macOS ARM64 jobs. This corrects the earlier manual count in
Tix comment 4138, which reported 8 Linux ARM64 and 12 macOS ARM64 jobs
(`159173132722` is `aarch64-unknown-linux-gnu`).

| Observation | Count | Minimum (s) | Maximum (s) |
| --- | ---: | ---: | ---: |
| Admission minus GitHub job start | 20 | 2.78 | 17.57 |
| Step zero start minus admission | 20 | -9.57 | -1.90 |
| Retirement minus GitHub job end | 20 | 16.42 | 49.62 |

Clock offsets between the local supervisor and GitHub are unknown. No Linux
x64 (`bel-ci`) telemetry exists in this set. Keep these values as signed
differences. Do not convert them into runner queue durations. Local supervisor
admission cannot show when a job first became eligible.

## Live v1.51.0 release runs

`evidence/live_attempts.csv` and `evidence/live_jobs.csv` record three live
`Release CLI` runs (four attempts, 91 unique job IDs) sampled every 30 seconds
(and every 5 seconds during publish).

| Run | Attempt | PR | Outcome | Linux x64 (s) | Linux ARM64 (s) | macOS ARM64 (s) | Total (s) | Carried |
| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 51585022772 | 1 | 769 | cancelled | 1109 | 3315 | 1041 | 5465 | 0 |
| 51590943472 | 1 | 772 | cancelled | 144 | 440 | 0 | 584 | 0 |
| 51592902277 | 1 | 774 | failure | 7635 | 4755 | 2089 | 14479 | 0 |
| 51592902277 | 2 | 774 | success | 745 | 4377 | 894 | 6016 | 16 |

The durations exclude skipped jobs, 16 carried-forward results on
`51592902277` attempt 2, and unassigned cancellations. Across the three runs,
25 jobs matched local admission events (`2.259` to `6.331` s after GitHub job
start).

### GitHub timestamp ambiguity

In `51585022772`, eight cancelled jobs had `assigned = 0` and `steps = 0`. Six
Linux x64 `checks` jobs stayed in `queued` status for 34 consecutive polls.
Job `159436772517` was still `queued` at `2026-12-24T12:47:10Z`, although its
terminal GitHub `started_at` timestamp was `2026-12-24T12:29:23Z`. Two
downstream placeholders (`build` and `publish`) were cancelled with zero queued
polls.

In `51590943472`, 14 cancelled jobs had `assigned = 0` and `steps = 0`. Twelve
`checks` jobs (Linux x64 and macOS ARM64) stayed `queued` for 4 polls. Two
downstream placeholders (`build` and `publish`) were cancelled with zero queued
polls.

Do not use terminal GitHub `started_at` timestamps without runner and step
evidence.

### Published v1.51.0 release (run 51592902277)

PR 774 merged at `2026-12-24T13:16:43Z` at
`9364ce76bb4c81d827d8e2d71e71e262a5422dd4`. Release `v1.51.0` published at
`2026-12-24T16:20:50Z`. The merge-to-publish interval was `11047` seconds.
Total assigned execution across attempts 1 and 2 was `20495` job seconds.
This value is not billable cost.

| Checkpoint | Attempt | Job | End (UTC) | Notes |
| --- | ---: | ---: | --- | --- |
| Select | 2 | 159535779558 | 2026-12-24T13:17:48Z | Carried from attempt 1 (`start` 13:16:49Z) |
| Checks retry | 2 | 159535779640 | 2026-12-24T16:03:30Z | `unit-tests` finished after attempt-1 failures |
| Build | 2 | 159555614987 | 2026-12-24T16:19:11Z | `x86_64-apple-darwin` queued 17 polls |
| Publish | 2 | 159564415911 | 2026-12-24T16:20:55Z | Tag published at 16:20:50Z |

Attempt 1 failed three checks: `lean` (`159462942276`, 29 queued polls),
`conformance-native` (`159462942311`), and `unit-tests` (`159462942468`).
Linux x64 ran serially; `rdf-preflight` (`159462942978`) stayed queued for 255
polls and ended at `15:27:51Z`. During attempt-2 build, the Apple VM was
observed suspended at `16:03` UTC and resumed at `16:09` UTC with one
supervisor recovery before builds started at `16:11:43Z`.

Operator verification outside the checkout confirmed tag `v1.51.0`, the six
release assets, `gh attestation verify` against `release.yml`, and both CLI
aliases reporting `1.51.0` (see Tix comment 4175).

## Billing evidence

`evidence/billing_2026_12.csv` stores the read-only GitHub organization
billing response for `tixology` and product `actions`, captured on
`2026-12-24 UTC`. It contains 26 rows from `2026-12-03` through `2026-12-24`.
Every row reports `net_usd = 0.0` due to included allowances.

- Hosted runner minutes (`2026-12-03` to `2026-12-06`): 17 `Actions Linux`,
  2 `Actions Linux ARM`, and 4 `Actions macOS 3-core` minutes.
- Daily `Actions storage` (`2026-12-04` to `2026-12-24`): 21 daily rows. The
  `2026-12-18` through `2026-12-24` subtotal is `803.516070369`
  GigabyteHours. The `2026-12-24` entry (`103.055079945` GigabyteHours) is
  partial and can grow after capture. Earlier Tix comment 4086 recorded
  `748.792177176` GigabyteHours for the same window before later accrual.
- The workflow `timing` API reported `0` billable milliseconds for macOS jobs
  on all three live runs (5, 5, and 12 jobs). Do not infer zero fleet cost
  from this value.

No per-run billing allocation exists. Approved hardware depreciation, power
meters, maintenance, reserved capacity, and CAD FX rates are missing. Both
incremental and fully allocated CAD costs remain unknown.

## Toolchain pins and runner capacity

`evidence/pins.json` freezes commit, tree, and Git blob SHAs for
`.github/workflows`, `.github/actions`, `.github/scripts`,
`.github/ci/Dockerfile`, and `Cargo.lock` at three revisions:

- `d39cfb5387ab2cc3895eca726dbf9bb5b8f67023` (33 files, run `51494735589`)
- `6e62997b184c2eb0d6d3aae79fa469e73e2b0d8a` (33 files, run `51505053660`)
- `9364ce76bb4c81d827d8e2d71e71e262a5422dd4` (36 files, release `v1.51.0`)

At `v1.51.0`, pinned versions are Rust `1.100.1`, `gh` `2.106.0`, `wrangler`
`4.170.0`, `rdflib` `7.4.0`, `worker-build` `0.9.0`, `lean4` `4.36.0`, and
`sccache` `0.21.0`, plus the three digest-pinned base images in
`.github/ci/Dockerfile` and all six `v1.51.0` release assets.

Non-secret `laptop-ci` supervisor settings record `job_limits` of
`linux-arm64 = 4` and `macos = 4`, `max_ready_listeners = 32`,
`poll_seconds = 10`, Actions runner `2.338.2` (with all three archive
SHA-256 digests), and Tart `2.40.1`.

The manifest records `null` with explicit gap reasons for:

- `bel-ci` configured `job_limits` and Actions runner version (organization
  runners API returned HTTP 403).
- Mutable `apt-get` and `npm` packages installed during live jobs.
- Hardware, power, maintenance, and CAD FX cost rates.

## Reproducible commands and digests

Run offline verification from the repository root
(requires a built `tix` via `TIXOLOGY_TEST_TIX_BIN` or `CARGO_TARGET_DIR`; see [README.md](README.md#ci-migration-source-contract-mci-01)):

~~~sh
python3 -B -m unittest discover -s docs/ci-migration
tix ci migration evidence-report
shasum -a 256 docs/ci-migration/evidence/*
~~~

To refresh exports (read-only API calls plus local collector snapshots):

~~~sh
tix ci migration evidence-export-live "$LIVE_SNAPSHOT_DIR" --dest docs/ci-migration/evidence
tix ci migration evidence-export-billing --dest docs/ci-migration/evidence
tix ci migration evidence-export-pins --dest docs/ci-migration/evidence
~~~

| File | SHA-256 |
| --- | --- |
| `billing_2026_12.csv` | `fa02f13702a1ab176fbf083f8669100f635ca953e1a5a02aa8a1254e2802bcd4` |
| `case_study_telemetry.csv` | `f5896d11387945c762d7ff97fd505b6f7298e4b606e267b544d53b1d3f2cd36f` |
| `live_attempts.csv` | `1f39e0681d4bb967cf15038c4a960afad29947364ed6b53e3f9ea13e29248988` |
| `live_jobs.csv` | `29e6ce639cdc8825916e9e148dbd567f6af1b7b5f2365eb3efd219ddb87abc13` |
| `pins.json` | `9cf5c54f185886c8ec99117c1035b460c28f3b974e0d16aee56fd21a0dca69da` |

## Remaining gaps for MCI-03

MCI-03 stays open. The following prerequisites remain incomplete:

- Isolated GitHub release endpoints and disposable registries are not ready
  for matched replay under [benchmark.md](benchmark.md).
- `bel-ci` configured capacity and authoritative job-eligibility telemetry
  are not available from this host.
- Approved hardware, power, maintenance, and CAD FX rates are not supplied.
- Matched paired trials depend on MCI-05, MCI-09, and MCI-10 readiness.
