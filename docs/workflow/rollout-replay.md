# Check workflow replay and dispatch

Use disposable SQLite and local workerd hosts. Build the role preview with
the test inputs for the handoff matrix. Use the same revision for both hosts.
Set NATIVE to the native binary, WORKER_CONFIG to a prebuilt local Wrangler
configuration, SIGNER to the test signer, and CLI to the tix executable.

```sh
export PYTHONPATH=crates/native/scripts
python3 -B -m unittest discover -s qa -p test_agent_replay.py
python3 -B -m unittest discover -s qa -p test_dispatch_profile.py
python3 -B qa/workflow_handoff_recovery_matrix.py \
  --native-bin "$NATIVE" --worker-config "$WORKER_CONFIG" \
  --signer "$SIGNER" --cli "$CLI" --agent local
python3 -B qa/workflow_dispatch_profile.py \
  --native-bin "$NATIVE" --worker-config "$WORKER_CONFIG" \
  --signer "$SIGNER" --sizes 1 8 32 --samples 20
```

For a model session, replace `--agent local` with `--agent claude`,
`--agent codex`, or `--agent agy`. Each option starts five new foreground
sessions per host and gate setting. These sessions use the selected service
and may incur charges. Install and review the matching plugin first.
The Claude command selects the checkout plugin. Codex and Antigravity use
their current installations. Codex must report hook activity for session
start, prompt submission, tool completion and stop. A hook failure stops
the test. A successful CLI replay alone cannot attest plugin installation.

The crash matrix runs 13 boundaries without an approval gate and 19 with it.
The new processes replay the recorded submission, ontology review, technical
review, integration and closeout. The fixture uses a temporary client home
and a synthetic actor for each loopback request. It compares the returned
receipt bytes and checks that the project snapshot did not change.

## Qualify mixed-stage claims

`make parity` runs the suggestion-pool replay and the mixed-stage dispatcher
fixture against SQLite and local workerd using the phased coordinator preview.
For already built preview hosts, run the dispatcher fixture directly.

```sh
python3 -B qa/workflow_role_matching.py \
  --native-bin "$NATIVE" --worker-config "$WORKER_CONFIG" \
  --signer "$SIGNER" --cli "$CLI"
```

The fixture qualifies one review slot with two simultaneous eligible reviewers
and verifies one durable lease. The builder signs with two DPoP keys under the
same issuer and subject and remains ineligible for review. The waiting CLI
records signed build demand while capacity is occupied, then claims build work
within 12 seconds of release and a build arrival while a peer can see review
work. An aged build replaces a review-only waiter when the same worker asks for
both stages.

The dispatcher rechecks grants and records the selected lease in one signed
operation. For eligible work that has crossed the aging threshold, the
oldest queued item comes first. Fresh candidates favor leases that expired
on the current work revision, followed by integration, review and build.
The fixture covers DPoP rotation for a stable issuer and subject. Principals
that enroll independently still require an authoritative identity link.

On one local Mac run of `make parity`, the fixture took 14.53 seconds on
SQLite and 4.06 seconds on workerd after compilation. The two-reviewer race
took 648 ms and 35 ms respectively. Each host offered one review slot and
retained a single review lease.

## Measure the queue

Each sample starts from a stopped synthetic database. One final enrollment
wakes the queue. Read the cursor delta and the ranked snapshot. Race two
signed requests from one principal for one slot. Require one new lease and
one resumption for the first ranked task. Read the cursor again and verify
that only one active lease remains. Discard one warmup for each queue size.

Wake time starts at the last enrollment response and ends at the winning
claim response. The winner can be an older task. Claim time starts just
before the two calls. Use the client monotonic clock and nearest ranks.
The step count covers the candidate SELECT from the scheduler on the
stopped database after each race. It includes statement preparation on a
fresh Python SQLite 3.51.0 connection. It excludes the rest of the handler.

The schema 93 build at 57febc56 used one slot and 20 measured races per
row. Both hosts ran on the same Mac under concurrent test load. All 120
races returned the ranked task, one new lease and one resumption.

| Host | Tasks | Wake p50 / p95 (ms) | Claim p50 / p95 (ms) | Candidate steps |
| --- | ---: | ---: | ---: | ---: |
| native | 1 | 808.08 / 1005.98 | 669.22 / 850.23 | 8493 |
| native | 8 | 1455.13 / 1827.43 | 1000.68 / 1312.96 | 9493 |
| native | 32 | 3766.66 / 4170.63 | 2169.59 / 2434.01 | 12925 |
| worker | 1 | 364.66 / 403.01 | 320.25 / 359.8 | 8507 |
| worker | 8 | 577.69 / 1192.36 | 437.56 / 1026.26 | 9507 |
| worker | 32 | 1230.88 / 1649.61 | 759.14 / 978.48 | 12939 |

## Check a separate client

On schema 89, a Linux ARM64 Lima guest on the same Mac ran the attested
v0.31.0 CLI from release commit f186c12f. The VM had no host mounts.
Each client used a temporary home and a loopback-only reverse forward.
Two runs returned 40 identical receipts across both hosts and gate settings
at work revision 1. The first 20 calls including transport and readback took
279 ms at p50 and 434 ms at p95. After submission and restart, before
dispatch, four additional processes used a separate reader to retrieve the
32,768-byte artifact. Each digest was
`8eeca803adeab860079ecd8f332d95f27fdeb24ab14b10a51100feae097e1c7e`.

The guest checks cover a separate operating system on the same physical
machine. The local timings exclude the deployed service. Use actual engine,
plugin and trace digests for managed activation. Keep the synthetic test
policy out of deployment builds.

## Reserve a single pilot build

Use a dedicated phase with one accepted child and parallelism and build
limit set to one. Stop unattended listeners. Use the preview CLI. Run from
outside an active signing session. If the installed CLI owns the native
signing profiles, add `--session-tix /path/to/installed/tix`. It opens the
session for the preview client without copying credentials. Give the reader access to the entire
phase and the builder its own exact task enrollment.

```sh
python3 qa/workflow_build_guard.py --tix "$CLI" \
  --origin "$ORIGIN" --project "$PROJECT" --phase "$PHASE" \
  --task "$TASK" --revision "$REVISION" --workflow-digest "$DIGEST" \
  --reader-profile "$READER" --builder-profile "$BUILDER"
```

The CLI signs requests. HTTPS protects the replies. A task tree ID alone
does not register a phase. Check the phase schedule if dispatch returns
403. A missing or unreadable schedule can return 404. Schedule occupancy
covers the phase. The ready list depends on the signer. The reader can see
an empty list even when the enrolled builder can claim the child.

Run once on one supervisor host. The guard requests an initial builder
lease. It does not launch processes. Only start work after checking the
receipt and current workflow state with the same builder profile. Bind
the start to that lease event and generation. Allow at least 30 seconds
before expiry. A workflow role lease lasts at most 300 seconds. Renew it
while the worker makes measurable progress.

The operator owns the records under `~/.local/state/tixology/build-guard`.
Keep them across supervisor restarts. They protect this pilot against
concurrent invocations and process crashes on a shared local filesystem.
They cannot coordinate different hosts or survive loss of that storage.

On an error, stop dispatch. Compare debug logs, the exact revision, lease
generation and signed workflow receipts with the worker exit record and
Git diff. A reservation can exist without a successful claim. A lost
reply can hide a successful claim. Never clear the reservation to retry.
Resume a verified handoff at its current stage. If the outcome is unclear,
keep the phase stopped and record an investigation. Require an independent
review of any repair before restarting. Use a new phase for a new pilot.

The reservation records the profile name, route and exact request body,
including the idempotency key. If the claim reply was lost, check current
state first. For an already committed claim, reconcile using the same
signer, route and bytes. A replay can return an expired receipt. Check
the current generation and expiry before acting on it.
