# DEV slot 3 idle recovery

The 2026-12-10 00:07 UTC monitor report showed that the slot 3 supervisor had
stopped. The signed status of its predecessor tix was `awaiting_review`.
The release for generation `d27d4f0b48ba` (prefix) identified artifact
`7b8b7f4f8c0054c6f47794bb2b59f2aa2c2b0746`. The clean checkout was at
`cf7f8a728ee089cba569f45486a69e6db6831804`. The release artifact is an
ancestor of the checkout commit. The guardian requires the two commits to be
the same when it uses a detached release to settle the predecessor.

The later signed status of the predecessor was `completed`. The guardian
recorded `signed_terminal_idle_checkpoint` at 00:37:43 UTC. It recorded
`unbound_idle_reconnect_started` at 02:05:31 UTC and a settled idle checkpoint
for supervisor PID 22248 at 02:05:36 UTC. The monitor at 02:46 UTC reported
slot 3 idle and slot 2 reserved for the coordinator. The checkout still had the
same clean commit.

## Proposed disposition

Use the signed terminal status as the basis for the idle recovery. Preserve
the detached release, the advanced checkout, and the supervisor records.
Preserve the separate slot 2 reservation. Ask the coordinator and former
claimant to record any conflicting evidence on the investigation tix.

## Verification

Read the predecessor status and its signed updates.

```sh
tix status pool-observer-provider-lease-e2a94435-221155-checkpoint
tix comments pool-observer-provider-lease-e2a94435-221155-checkpoint
```

Verify the commit relation from a checkout that contains the two commits.

```sh
git merge-base --is-ancestor \
  7b8b7f4f8c0054c6f47794bb2b59f2aa2c2b0746 \
  cf7f8a728ee089cba569f45486a69e6db6831804
```

Compare the slot 3 checkout commit with the release artifact. In the native
pool directory, check `guardian-evidence.ndjson` for the terminal idle
checkpoint and the reconnect. Check `monitor/latest.json` for the idle state
and the slot 2 reservation.

Set `TIXOLOGY_POOL_TEST_RUNTIME` to the absolute path of the installed native
pool runtime. Run the fixture from the repository root. The fixture checks
the exact detached release and the signed terminal status in temporary slots.

```sh
PYTHONDONTWRITEBYTECODE=1 TIXOLOGY_POOL_TEST_BASELINE=1 \
  python3 -m unittest \
  qa.test_native_pool_rollover.Rollover.test_guardian_idle_recovery_checks_the_same_exact_release
```

The [investigation tix](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-slot3-supervisor-missing-d27d4f0b48ba)
records the original failure and the proposed disposition.
