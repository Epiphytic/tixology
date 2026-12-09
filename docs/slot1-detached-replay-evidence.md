# Slot 1 detached hold replay

The affected tix is `workflow-reviewed-stack-integration`. This record adds
evidence to the [retained review claims incident](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-capacity-retained-review-claims/turns?after=851).

On December 8, 2026, at 20:28 UTC, the slot 1 launcher reported
`the service did not acknowledge detached handoff`. The guardian recorded
the exit of PID 18683. At 20:28:28 UTC, the original signer still held generation
`25e5fdd3`. Its lease expiry was 20:39:54 UTC. The monitor reported a clean worktree, one accepted update, and
zero prepared completions. The revision 2 hold receipt lookup returned HTTP 404.

A later signed read in the investigation session returned the same claim generation. The detached review read returned `supported: true` with `state: null`. The receipt read for the armed operation returned HTTP 404. A local read of the slot 1 outbox identified the operation for this check. The slot 1 worktree had no entries in `git status --porcelain`.

[Slot 1 sequence 945](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-slot1-detached-replay-unacknowledged-20261208/turns?after=944) records this signed readback at 21:57:12 UTC.

The pre-fix signed SQLite test returned HTTP 409 with
`existing claim review controls this lease`. See
[incident sequence 852](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-capacity-retained-review-claims/turns?after=851).
The live launcher log contains only the general error. The HTTP status and
cause of the live write error are unknown. The cause of the outbox selector
issue is a separate investigation. The correction for the legacy review
check is in [PR 101](https://github.com/Epiphytic/tixology/pull/101).

## Verification

Run these reads with a signer that has access to the affected tix. Set `HOLD_OPERATION_ID` from the preserved, armed slot 1 outbox entry for revision 2.

```sh
tix status workflow-reviewed-stack-integration
tix request GET /tasks/workflow-reviewed-stack-integration/detached-review
tix request GET "/tasks/workflow-reviewed-stack-integration/detached-review/receipts/$HOLD_OPERATION_ID"
tix comments workflow-reviewed-stack-integration --after 696
```

Use [updates 697 and 698](https://tix.dev.epiphytic.org/projects/tixology/tasks/workflow-reviewed-stack-integration/turns?after=696) to verify the revision 2 review submission and its `changes_requested` decision. Updates 805 and 815 give the original signer authority for the hold. Updates 821, 823 and 838 record separate test and review evidence.

The coordinator confirmed the original claim in the December 8 readback at
22:02:48 UTC. See
[supervisor incident sequence 953](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns?after=952).
Keep the `changes_requested` decision in the record. Give the evidence to the
project coordinator and the original claimant for the next decision. Require
an exact signed release receipt before treating the hold as delivered.
