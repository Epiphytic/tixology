# Native pool supervisor status timeouts

## Incident on 2026-12-08

The investigation records signed status calls that exceeded 12 seconds before
the recovery supervisors stopped. The affected tix were Stack, dashboard
qualification, and W2a. Between 02:10:46 and 02:10:49 UTC, the guardian recorded
`outside_expected_live_generation` with signed status `open` for each tix.
The last native receipts before the loss required review. The incident intake
records stopped hosts, clean retained worktrees, and no prepared completion
or pending delivery.

The recovery supervisor has direct signed status calls outside its held-lease retry loop. A timeout in a direct call can exit the supervisor before it checks the lease again. The timeout does not establish the server state. The available incident evidence does not identify the cause of the slow response or prove which status call timed out in each process.

The guardian log records operator launches at 02:46:39–02:46:40 UTC. The following signed DEV status reads on December 8 confirm the later dispositions. Use the signed comments for authority on each tix.

| Tix | Guardian record (UTC) | Later signed disposition |
| --- | --- | --- |
| `workflow-reviewed-stack-integration` | 02:10:46.654, supervisor 73792 | `claimed` under a later generation. Sequences 805 and 815 authorize an exact hold for that claim. Sequence 838 records independent evidence review and preserves the prior service decision. |
| `agent-activity-dashboard-qualification` | 02:10:48.213, supervisor 96298 | `held`. Sequence 822 authorizes that hold and identifies the remaining collector reconnect and cross-task checks. |
| `workflow-handoffs-2a` | 02:10:48.755, supervisor 51532 | `claimed` under a later generation. Sequence 856 records the independent deferral of readiness 654 and directs the coordinator to preserve the existing claimant and prototype. |

The incident record is [pool-supervisor-timeout-reopened-20261208](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns). To check a disposition, run `tix status TIX_ID` with the tix ID in the table. Use `tix comments TIX_ID --after SEQUENCE` with a cursor before the cited sequence to read the signed record. A later status can differ from this investigation snapshot.

[Sequence 947](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns?after=946) records the signed status snapshot.
[Sequence 948](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns?after=947) identifies the documentation candidate and its checks.
In the 22:02:48 UTC readback, the coordinator confirmed that Stack still held
generation `25e5fdd3` and W2a still held generation `410b8725`. Dashboard
qualification was still held. The 22:00 UTC host snapshot showed no builders
for slots 1 and 2. Direct process inspection was restricted at the later
check. See [sequence 953](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns?after=952).

At 22:04 UTC, the coordinator recorded the completion of the readback child
and the dispatch of the next eligible tix. The supervisor incident remained
`awaiting_review`. See
[pool sequence 959](https://tix.dev.epiphytic.org/projects/tixology/tasks/native-build-pool/turns?after=958).

## Proposed change for independent approval

Apply bounded retries to signed status reads in the exact-claim recovery supervisor.
Cover the initial read, the validation after claim resume, the read after outbox
settlement, and the held-lease poll. Calculate the retry limit from the known
lease expiry and the time necessary for the next operation. Keep the initial
read to one attempt if the runtime has no trusted lease deadline.

Use a monotonic clock for the retry budget. Keep the 12-second timeout per call. Permit at most three attempts with up to five seconds between attempts. Start an attempt only if the remaining budget can contain the call and the required operation margin. Recheck the margin after the response. Retry a timeout of the read only. Stop on a signed response that fails the applicable state or identity checks.

Use the existing signer, tix, claim, generation, worktree, and outbox checks
before each existing transition. Keep the terminal and detached receipt checks.
Use the existing receipt rules for writes. Record the failed read if the read
budget expires. Keep the worktree and outbox available for the coordinator.
Use the existing authorization rules for new claims and review decisions.

## Verification for the runtime change

The pool runtime is outside this repository. Its isolated `guardian-fixture.py` has a held-lease status timeout case. It also checks that a guardian read timeout leaves state unchanged and that an unsettled outbox prevents fresh admission.

Sequence 948 records nine passes in the existing isolated guardian fixture.
The installed CLI did not support `trace recovery-report`. The
`trace inspect` command reported that trace collection was disabled. The
runtime proposal still requires authorized source scope, regression tests,
and independent approval.

Add deterministic cases to the runtime fixture after approval. Inject a timeout
before the first successful exact status read. Verify that the supervisor stops
at its attempt limit. Verify that it also stops at its lease deadline. Return
signed open, wrong owner, wrong generation, expired lease, and terminal responses
after a timeout. Check each existing state rule. Verify that a changed worktree
prevents the next host from starting where the current rules require it. Repeat
the check with an unsettled outbox. Count launches and writes after replay.
Verify that a timeout in a write does not enter the status retry loop. Verify
the authorized handoff on dev with a fresh host. Check the signed receipt
before closing the incident.
