# Agent pool custody

A pool is the single durable writer for one enrolled host's registry
reservations. Install counts are logical capacity. This crate does not
provision processes, attach terminals, sign as the assigned worker, or
perform network requests on its own.

The supervisor creates a pool in an owned mode 0700 directory with a
registry and a signed fresh capacity report. It implements
`DurableAuthority` using an operator checkpoint signer and an independently
retained compare-and-set anchor. Keep that anchor outside the pool
directory and protect it against rollback. Mutations stage and sync a
digest-named snapshot while retaining the prior active copy. Only after
the anchor compare-and-set succeeds does the writer promote that snapshot.
On reopen, the active or staged bytes must match the authoritative anchor's
exact digest and the signed registry checkpoint before they can be used.
An uncommitted newer snapshot cannot advance recovery. This keeps the
prior custody available before a CAS and the new custody available after a
CAS with a lost reply. A missing or inconsistent anchor holds recovery.

The pool retains at most 16 staged snapshots. Ordinary mutations may use
15. On reopening at that limit, the pool uses the reserved slot to stage
a successor that advances only the pool sequence. Retries stage the same
digest for the same anchored predecessor. If an earlier CAS wins, recovery
verifies and uses that winner. Candidates remain available until the
authority confirms a sequence that settles them.

If creation stops between staging the first snapshot and committing its
anchor, `open` refuses to run and `create` refuses to replace the staged
bytes. Resolve the initial CAS with the independent authority. If it
committed, reopen using its exact anchor and staged snapshot. If the
authority confirms the first CAS can no longer commit, initialize in a
fresh private directory under the supervisor's enrollment procedure.

1. Register permanent named individuals and configure installed slots with
   `scale`. Enqueue eligible candidates with an operator-pinned model and
   identity mode. The returned operation ID is the exact claim ID to
   prepare with the authenticated broker. Use a distinct attested session
   signer for each assignment. The broker adapter must verify the current
   claim-session attestation and use fresh signed credentials for every
   dispatch or reconciliation. Local custody and a previously verified
   response convey no broker authority.
2. Pass the ticket, exact `ReadyView`, and host `Placement` policy to
   `pickup`. The oldest candidate with usable model and identity capacity
   goes first. The supervisor must cancel queued candidates that it can
   no longer place. An unplaceable queue head can otherwise block later
   candidates until its expiry. Sliding rate limits, slot cooldowns, and
   pending or held reservations survive restart. The pool persists the pending claim and
   registry allocation before asking the broker to submit it. Only its
   newly returned pickup is usable for a supervised launch.
3. On recovery, existing allocations remain held. Use `held_request` to
   inspect the original exact request and `reconcile_claim` to retain a
   verified broker result. Neither method returns a wake permit. A retry,
   if the supervisor can authorize it, uses the same exact request.
4. Release a completed lease with signed completion, revocation, and
   cleanup proofs in that order. If a verified acceptance never started
   work, put it in held custody and require revocation, signed
   never-started-and-settled evidence, then cleanup. For an unresolved
   request, require revocation, positive broker claim absence, then cleanup.
   The operator attests broker evidence and any verified non-start, and the
   enrolled host signs cleanup. All proofs bind the original task, grant,
   signer, operation, admission, and any accepted generation and claim ID.
   Once a late acceptance is recorded, prior absence proofs cannot release
   it. Stale capacity can prevent new admission while existing custody is
   reconciled and released with fresh evidence. Elapsed time and missing
   replies cannot release capacity.

## Transfer ownership of one native slot

Use an independently protected `OwnershipAuthority` alongside the pool's
`DurableAuthority`. The ownership authority retains a separate monotonic
compare-and-set record for the exact `SlotPin`. Initialize its guardian
genesis explicitly before enabling either scheduler. The guardian projection
at `scheduler-anchors/slot-N.json` uses this format.

```json
{"epoch":0,"digest":"0000000000000000000000000000000000000000000000000000000000000000","owner":"guardian"}
```

Later records use the digest verified by `SignedTransfer::anchor` and an
owner of `rust` or `guardian`. The authority protects this record against
rollback and exposes it to the guardian through a trusted adapter. Both
schedulers require an anchor. Keep the anchor outside the slot directory and
retain it independently of any backups of that directory.

1. Dispose of any unresolved custody through the incumbent scheduler. Open
   the canonical native pool directory with `migration::Slot::open`. Provision
   owned `guardian.lock` and `slot-N/launch.lock` files with group and other
   write disabled. Create a dedicated idle pool with `Pool::create_for_slot`,
   using the same project, host, and operator and a slot range of zero to one.
   `Slot::owner` supports read-only shadow checks without broker calls.
2. Obtain an operator-signed `Transfer` over the exact predecessor ownership,
   successor epoch and owner, native slot and generation, fresh clean
   inventory digest, and the drained pool target returned by `migration_target`.
   `Slot::transfer` locks the guardian first and the slot second, then invokes
   the trusted inventory observer. The observer checks current local and
   broker evidence under those locks and refuses ambiguous custody. Hash the
   inventory observations independently of migration journals and lock files.
3. Transfer first stages the signed record in the private
   `scheduler-owner.json` and creates `managed-owner.json` before advancing
   the independent anchor. The guardian refuses dispatch whenever the
   managed marker exists. Managed `Slot::pickup` requires the signed record,
   anchor, marker, and original pool instance to agree. It holds `launch.lock`
   through the reservation and broker call. The ordinary `Pool::pickup`
   entry point refuses slot-bound pools.
4. After an interrupted CAS, `Slot::reconcile` publishes only the precise
   record confirmed by the independent anchor. A CAS that has not committed
   leaves both schedulers held. To resume the transition, reuse the exact
   signed request while its deadline and observed inventory still match.
   Preserve an unresolved staged record if the outcome remains unknown.
5. For rollback, settle all claims with the existing signed pool proofs,
   cancel any outstanding tickets, and scale the pool to zero. Sign the
   rollback using the exact resulting pool anchor and current clean native
   inventory. The guardian resumes only after its new external anchor and
   retained `guardian-owner.json` receipt agree and the managed marker has
   cleared. A crash during publication leaves the marker in place until
   reconciliation verifies the committed rollback.

The migration test uses a disposable slot-4 directory and an independent
test authority. It exercises a child exit after the exact claim request,
recovery of held custody, and signed settlement before rollback. Set
`TIX_MS06_PYTHON_GUARD` to the repository's `scheduler_guard.py` to exercise
the Python guard on that same fixture. The test uses synthetic broker
receipts and a logical pool. Its lock and process checks run locally.
