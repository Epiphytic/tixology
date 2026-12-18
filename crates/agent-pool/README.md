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
