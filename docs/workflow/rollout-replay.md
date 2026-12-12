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
