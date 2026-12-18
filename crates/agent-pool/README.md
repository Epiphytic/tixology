# Agent pool custody

A pool is the single durable writer for one enrolled host's registry
reservations. Install counts are logical capacity. This crate does not
provision processes, attach terminals, sign as the assigned worker, or
perform network requests on its own.

The supervisor creates a pool in an owned mode 0700 directory with a
registry and a signed fresh capacity report. It implements
`DurableAuthority` using an operator checkpoint signer and an independently
retained compare-and-set anchor. Keep that anchor outside the pool
directory and protect it against rollback. A missing or inconsistent
anchor holds recovery. A write with uncertain durability prevents further
scheduling until reconciliation.

1. Register permanent named individuals and configure installed slots with
   `scale`. Enqueue eligible candidates with an operator-pinned model and
   identity mode. The returned operation ID is the exact claim ID to
   prepare with the authenticated broker. Use a distinct attested session
   signer for each assignment.
2. Pass the ticket, exact `ReadyView`, and host `Placement` policy to
   `pickup`. The oldest candidate with usable model and identity capacity
   goes first. Sliding rate limits, slot cooldowns, and pending or held
   reservations survive restart. The pool persists the pending claim and
   registry allocation before asking the broker to submit it. Only its
   newly returned pickup is usable for a supervised launch.
3. On recovery, existing allocations remain held. Use `held_request` to
   inspect the original exact request and `reconcile_claim` to retain a
   verified broker result. Neither method returns a wake permit. A retry,
   if the supervisor can authorize it, uses the same exact request.
4. Release accepted custody only with signed completion, revocation, and
   cleanup proofs in that order. For unresolved attempts, revoke first,
   then obtain positive broker proof that the original exact operation
   left no lease, then verify cleanup. The operator attests broker
   evidence and the enrolled host signs cleanup. The proof request binds
   the original task, grant, signer, operation, admission, and any accepted
   generation and claim ID. Elapsed time and missing replies cannot
   release capacity.
