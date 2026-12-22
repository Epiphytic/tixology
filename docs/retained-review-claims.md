# Dev pool retained review claims

This record covers the December 8, 2026 capacity incident.
The [incident tix](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-capacity-retained-review-claims/turns)
contains the signed coordinator updates.

## Timeline

- Slot 1 exited at 02:55 UTC. Repeated holds kept the same generation.
  At 03:33 UTC the supervisor exited and acknowledged revision 2.
  Incident sequences 788 and 789 record the coordinator's timeline instructions.
- At 17:25–17:27 UTC, three retained claims occupied the pool.
  All three slot signers could see `deterministic-race-lease-conformance` in
  their ready lists. The supervisors renewed the leases.
  The last child receipts reported `review_required` after the children exited.
- At 20:13:14 UTC, the coordinator confirmed that all three supervisors
  still held the original signed generations. The recovery holds had no
  attached Codex or Claude child. The redacted logs contained approval prompts,
  missing completion acknowledgements, and one cursor conflict.
  These observations do not establish the cause of each exit. See sequence 793.
- The coordinator verified the reviewed handoff correction from PR 89 on dev.
  The isolated canary closed its review, hold, and successor. See sequence 817.
- Slot 3 sent a signed hold to the coordinator for dashboard qualification.
  Receipt `082460f26c83292de405e665de9d8c1eaabbb423d3b6a0314c4961159ab63ecb`
  identifies the accepted hold. Slot 3 then claimed Phase P through the normal
  claim route. Phase P later released its slot with receipt
  `5bc933c77313fe048ad0203aef6a908a6ea07d7241e99db2ea534e416efa5153`.
  A fresh worker took `optional-beads-sync`. See sequences 828 and 835.
- The signed review route then accepted the optional Beads sync submission.
  Sequence 878 identifies release receipt
  `dc8f2d635f9fb346f882747649587d1b7a9519bb22e944d930fab7f65e66618d`.
  The coordinator verified independent review, a changes-requested disposition,
  and requeue. The route listener retired the review scopes after signed
  requeue. Slot 3 took `hook-continuity-interrupted-worker`.
- At 21:18:33 UTC, the coordinator recorded a separate gap in the optional Beads
  sync review route. The released generation `b224251c` had no active reviewer
  or operations route. After the coordinator restored the scoped roles,
  the reviewer took the review and recorded `changes_requested`. Owner turn
  909 let the listener create both roles for generation `c30fdaa6` before
  release. See [incident sequence 919](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-capacity-retained-review-claims/turns?after=918).

## Signed state readback

The table records a December 8 snapshot. Signed incident sequence 902 records
the 21:12 UTC capacity check at 21:13:35 UTC. The hook-continuity row comes from
the original incident report. Sequence 878 records its earlier claim.
The generation prefixes identify the two retained leases. The signed sequences
contain the full identifiers.

| Tix | Signed state | Evidence and next action |
| --- | --- | --- |
| `workflow-reviewed-stack-integration` | Claimed, generation `25e5fdd3` | Revision 2 readiness 697 names PR 79 head `1a939b6e3f1a99b11bff0fa4d85a08a3607d14c8`. Sequence 698 records `changes_requested`. Sequence 838 preserves that disposition. Sequence 805 authorizes the original claimant to send the hold. Incident sequence 852 records the SQLite HTTP 409 reproduction tracked in PR 101. The [slot 1 replay record](slot1-detached-replay-evidence.md) gives the live evidence. The coordinator and original signer must confirm an authorized route and a signed release or successor receipt. Track the selector issue on `pool-slot1-outbox-selector-mismatch`. |
| `workflow-handoffs-2a` | Claimed, generation `410b8725` | Sequence 856 records independent deferral of readiness 654 for revision 4. PR 90 merged at `82d07ad`. The coordinator can resume the original claimant for the remaining lifecycle and dual-host work. Give the claimant the signed disposition before that work starts. |
| `agent-activity-dashboard-qualification` | Held | The signed hold released slot 3. Dashboard reconnect and before-timer qualification remain open. |
| `hook-continuity-interrupted-worker` | Awaiting review | Review is now a separate signed state. Use the detached review route for that tix. |
| `deterministic-race-lease-conformance` | Completed | Sequence 785 confirms independent review and PR 98 merge `068c0e13bb50f7934a58311c54f9e80b76a8f728`. SQLite and local Workerd passed the contention and expiry checks. |

The stack maintainer left historical releases v0.22.0 through v0.25.0 failed.
Stack sequence 831 forbids reruns and tag or asset backfills.

The coordinator checked the original Stack and W2a generations again at
22:02:48 UTC. Dashboard qualification was still held. The 22:00 UTC host
snapshot showed no builders for slots 1 and 2. The 22:04 UTC check verified
slot 3 at work on `reviewer-retry-deferred-intake`. See
[supervisor incident sequence 953](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-supervisor-timeout-reopened-20261208/turns?after=952)
and [pool sequence 959](https://tix.dev.epiphytic.org/projects/tixology/tasks/native-build-pool/turns?after=958).

## Verification and limits

Run `tix status TIX_ID` for each row. Read the cited turns with
`tix comments TIX_ID --after SEQUENCE` using a sequence before the cited turn.
Run `git show -s 3e9041e 82d07ad 068c0e1` to check the local merge records.
Run `cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology`
to check both repository graphs.

A local signal-zero probe found that the two old slot 1 process IDs in
sequence 793 no longer existed. The sandbox prevented process inspection for
the other historical IDs. Current host activity for the two retained leases
requires a host check. A signed claim status verifies the claim at the time
of the read. The dated coordinator snapshots give separate host evidence.

The installed CLI did not provide `trace recovery-report`. A retained debug
CLI returned zero events and zero issues for the checkout-local report. Its
project report failed with an operating-system permission error. These gaps
prevent a complete reconstruction of the recovery trace. Use the signed
receipts for the recorded transitions.

## Resume or retire a retained review

Use `tix review inspect TICKET` to read the state and available actions. The
named next owner can release a hold with a signed request. A coordinator with
reassignment authority can recover a hold if the named owner lost access.

```sh
tix review resume TICKET --handoff-operation-id HOLD --operation-id RESUME \
  --evidence "The blocker has cleared"
```

An accepted artifact can still use `tix review closeout TICKET --landed REF`
when local Git can establish ancestry or exact tree equality. When a different
implementation landed, prepare one JSON binding file with the retained handoff,
the reason and evidence, and one complete replacement binding.

| Field | Source |
| --- | --- |
| `handoff_operation_id`, `revision`, `generation`, `review_generation`, `artifact_head` | Exact retained handoff from `tix review inspect` |
| `replacement_id`, `replacement_revision`, `replacement_generation` | Ticket replacement and completion from `tix request GET /tasks/REPLACEMENT/revision/effective` |
| `replacement_commit`, `replacement_tree` | Git replacement using its exact Git commit and tree IDs |
| `reason`, `evidence` | Reason string and array of evidence strings identifying the replacement and verification |

The holder of task READ and APPROVE first signs the authorization, naming the
coordinator's public key. Neither may be the retained submission's author.
The coordinator needs task READ and WRITE. For a ticket replacement, both need
READ on that ticket. For a Git replacement, both CLI commands check exact tree
equality and ancestry of the replacement commit against local `origin/main`.
Use `--trusted-main REF` if your trusted main ref has a different name. The
server records the signed evidence and does not fetch Git objects.

```sh
tix review retire-authorize TICKET --binding binding.json \
  --operation-id AUTHORIZATION --coordinator COORDINATOR_PUBLIC_KEY
tix review retire TICKET --binding binding.json \
  --operation-id RETIREMENT --authorization-operation-id AUTHORIZATION
```

Retirement records a superseded resolution for a ticket replacement, or an
obsolete resolution for a Git replacement. Both preserve the retained handoff,
independent acceptance evidence, and disposition receipts. The
retained ticket has no completion or merge commit. Ordinary task prerequisites
are satisfied only while the exact bound replacement completion remains
authoritative. A Git-only replacement never satisfies a task dependency. The
graph guard can refuse retirement if it creates a newly infeasible dependent.
Existing pinned workflow integration and phase acceptance
continue to require their own successful completion evidence.

After a lost response, read the exact receipt with
`tix review inspect TICKET --operation-id OPERATION` using the same signer.


Run `PYTHONPATH=crates/native/scripts python3 -B qa/detached_review_disposition.py`
for signed local workerd qualification. Add `--native` for SQLite HTTP.
