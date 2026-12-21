# Choose an isolation level for local work

Use a prepared environment to avoid reinstalling dependencies between tickets.
Give each ticket a fresh agent process, a private home and temporary directory,
and a separate signed assignment. The trusted supervisor keeps the provider
ledger, Podman socket, assignment credentials and cleanup authority outside
the runner. Starting a Tix listener alone does not start this supervisor.

## Configure the supervisor

For trusted work in one project, start with independent workspaces. Pass this
`EnvironmentTemplate` to `AssignmentPolicy` in the supervisor.

```json
{"version":1,"minimum":"worktree","allow_sequential_checkout":false}
```

For a sequential queue that can safely share a verified clean checkout, use
a template with minimum `process`, allow sequential checkout and explicitly
request `Process` for each eligible assignment. If either opt-in is absent,
the template defaults to at least worktree isolation. With no template or
other isolation request, existing deployments retain their previous behavior.

To require a fresh container for one ticket, first register
`environment.isolation` as a mandatory label in the project's eligibility
policy and attest the worker session. The [signed eligibility
test](../../qa/eligibility_policy.py) shows the full request sequence. Include
this field in the ticket document.

```json
{"execution_requirements":{"environment.isolation":"container"}}
```

The strongest requirement from the template, operator, worker, secrets,
ticket and explicit request wins. Mutually untrusted assignments require a
fresh VM. Refuse unsupported levels. Process and worktree reuse assume trusted
code. Separate working directories do not protect against hostile processes
running as the same account. The local warm client path accepts only trusted
assignments with no protected secrets or plugins and an approved loopback
model endpoint. A stronger boundary still requires an approved network policy.

For a small pool, pass these example `PlacementLimits` to
`Ledger::configure_placement` with the current timestamp in milliseconds.

```json
{"min_warm":0,"max_warm":2,"max_tasks":20,"max_age_ms":3600000,"max_idle_ms":300000}
```

This allows idle capacity to drain after five minutes. A supervisor must
run reconciliation and verify actual disposal. Limits alone never provision
a host. Configuring placement permanently versions this ledger. Keep a
matching supervisor available for recovery.

## Prepare, reuse and retire

1. Pin the project, trust domain, base image, engine, platform, toolchain,
   policy and dependency digests. Recompute them after a lockfile, runtime
   or policy change. Reject incompatible capacity even when a slot is idle.
   Verify cached material before use and keep the cache outside the checkout.
2. Follow the [reservation and cleanup steps](../../crates/agent-environment/README.md).
   A new container or VM offer requires separate provisioning authorization.
   Recheck the selected slot after claim. Hold custody on a race.
3. Preserve the accepted result before cleanup. On interruption recover
   the exact signed attempt. Never replay a settled turn. Quarantine a dirty
   checkout, an unknown output or an unverified cleanup. Keep any active
   sibling slots intact.
4. Inspect [local placement status](operator.md#check-local-warm-capacity).
   To stop reuse, close admission, reduce both warm limits to zero and drain.
   Verify disposal by generation before retiring each environment. Keep
   ambiguous resources fenced until independently reconciled. For rollback
   to a legacy supervisor use a separate ledger and a new identity.

## Repeat the local benchmark

Use Apple Silicon with Lima 2.3.0, VZ, a cached Debian ARM64 cloud image
and outbound access to the guest package mirrors during preparation. Use
an account permitted to boot disposable VMs. From the repository root,
set `TIX_TEST_LIMA_IMAGE` to the absolute path of the image, then run this
Bash script. Each command creates its own private Lima directory. The test
checks exact disposal before deleting that directory. On failure retain the
log and reconcile the printed directory before retrying. Keep failed runs
out of the comparison.

```bash
set -euo pipefail
export TIX_TEST_LIMA_IMAGE
export TIX_TEST_LIMACTL="$(command -v limactl)"
digest=178e4a70e7a35e1dc7f3b5c319fb30dea8878a948d0ae7447756597871f12b7c
printf '%s  %s\n' "$digest" "$TIX_TEST_LIMA_IMAGE" | shasum -a 256 -c -
mkdir -p qa/target
logs=$(mktemp -d qa/target/qualification.XXXXXXXX)
for arm in vm container process worktree parallel
do
  mode=$arm
  slots=1
  if [[ $arm == parallel ]]; then mode=worktree; slots=2; fi
  TIX_TEST_BENCH_MODE="$mode" TIX_TEST_BENCH_SLOTS="$slots" \
    TIX_TEST_BENCH_START=1 TIX_TEST_BENCH_COUNT=20 \
    cargo test --locked --manifest-path crates/agent-localvm/Cargo.toml \
      --lib qualification_offline_isolation_modes -- --ignored --nocapture \
      2>&1 | tee "$logs/$arm.log"
done
for variant in worktree parallel
do
  python3 -B qa/warm_benchmark.py "$logs"/{vm,container,process}.log "$logs/$variant.log"
done
```

Each task writes a numbered input, copies it eight times and verifies its
SHA-256 digest. The runner checks an empty home and temporary directory and
writes a synthetic marker. Warm assignments also test generation replay
after completion. The worktree runner creates and removes a detached checkout
at the pinned fixture commit. This measures local orchestration and filesystem
work. It excludes model latency, remote Tix calls and protected credentials.

Each guest has 2 vCPUs, 1024 MiB of memory and an 8192 MiB disk. One slot
receives 1.5 CPUs and 768 MiB. Two slots receive 0.75 CPU and 384 MiB each.
The VM baseline runs the workload directly in each new guest. Other modes
share one guest per arm. A fresh container uses the preloaded image for each
task. Process and worktree modes reuse the same container per slot and start
a new process each time. A cache hit here means another assignment already
used that warm slot. Package downloads during preparation are reported
separately from guest network traffic. The guest uses trusted NAT. Only
the containers have networking disabled.

## Observed results on Apple Silicon

The comparison used Lima 2.3.0, Podman 5.4.2 and Git 2.47.3, with the image
above. All 100 outputs matched their expected digests across the five runs.
All 24 measured guest directories were gone after teardown. Both single-slot
warm runs reused a slot 19 times. The two-slot run reused slots 18 times.
Fresh containers and VMs had zero slot hits.

Times are milliseconds, with nearest-rank percentiles. Startup counts new
capacity allocated for one task. On an already started slot, launching the
process is included in task time. Task time includes cleanup. The last column
divides elapsed time including shared costs by 20. Warm modes use measured
batch wall time including replay and observation probes so overlapping tasks
are counted once. Fresh modes use summed task timings and shared costs,
excluding inter-task probes.

| Mode | Startup p50 / p95 | Task p50 / p95 | Cleanup p50 | Shared cost | Average including shared cost |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fresh VM | 11291 / 12667 | 14247 / 15220 | 2897 | 0 | 15783 |
| Fresh container | 698 / 828 | 1465 / 1680 | 559 | 23740 | 2682 |
| Process | 0 / 0 | 831 / 1038 | 377 | 56249 | 3975 |
| Worktree | 0 / 0 | 883 / 1025 | 397 | 25301 | 2503 |
| Two worktree slots | 0 / 0 | 789 / 836 | 339 | 25733 | 1819 |

The prepared worktree batch took 24.76 seconds with one slot and 10.65 seconds
with two (0.81 and 1.88 tasks per second). Each Podman guest downloaded
60,287,876 bytes of package archives once. Preparation varied from 8.69 to
41.79 seconds. The process run incurred the longest preparation. Guest boots
used a cached image. No task requested package downloads. Guest-wide inbound
traffic during individual tasks ranged from zero to 596 bytes.

| Mode | Active CPU ticks | Change in available KiB | Workspace filesystem used KiB | Change in allocated VM disk KiB |
| --- | ---: | ---: | ---: | ---: |
| Fresh VM | 2 | -556 | 64 | 0 |
| Fresh container | 41 | 4196 | 64 | -156 |
| Process | 23 | -4988 | 64 | 32 |
| Worktree | 25 | -632 | 188 | -164 |
| Two worktree slots | 36 | -4740 | 188 | -68 |

Resource columns are medians. CPU, available memory and allocated disk deltas
cover guest activity around each task, excluding shared boot and preparation.
Memory and disk can be reclaimed during a measurement. Filesystem use is
sampled with the effect present. Parallel observations overlap and must not
be summed. Several independent runs overlapped on the host. Package mirrors
and host load varied. These are short synthetic tasks, so measure your own
builds before choosing capacity or predicting model throughput.

Start trusted projects with worktree isolation and try a second slot when
tasks can proceed independently. Process reuse saved little median latency
here and requires stricter cleanup. Choose a fresh container for a separate
filesystem and process boundary, and a fresh VM for mutually untrusted work.
