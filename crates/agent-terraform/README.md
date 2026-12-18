# Reviewed Terraform capacity adapter

The adapter pins the backend identity, workspace, Terraform state lineage,
resource address, and plan reviewer in `Definition`. Register
`Definition::provider()` with the signed provider ledger. A workspace carries
one managed allocation at a time.

Make a separate `ApprovedPlan` for create and delete. The review signature
binds the exact saved plan SHA-256, full before-state digest and serial,
the fingerprint of all unrelated entries, complete projected changes,
expiry window, and the ledger ownership fence. The adapter accepts exactly
one create or delete at the reviewed capacity address. It refuses replace,
update, read, and additional changes. Delete requires its own review and
locked evidence that the exact owned resource has drained.

The `Backend` supplies an exclusive lock for the pinned workspace and
lineage. Under that lock, the adapter independently compares the saved
plan projection and before-state, then passes the same immutable plan
bytes and a durable ledger operation token to `apply`. A transport must
persist the token and review digest before dispatch, honor the deadline
and state checks during apply, and preserve unrelated state. It must
expose only redacted state fingerprints. Saved plans can contain secrets
and must be handled as trusted private input.

A missing or interrupted reply leaves the allocation pending. Reopen the
ledger, register the original plan and review, then use a fresh signed
reconcile action. The adapter reads terminal operation evidence and
independent state under the backend lock. It will not reapply a pending
plan. A terminal no-effect proof must fence that token against later
execution. Only then can a new shortage get newly reviewed capacity.
State drift, lock contention, or ambiguous provider disposition cannot
be treated as successful application or cleanup.

This crate includes a simulated backend. It does not invoke Terraform,
perform a refresh or replan on a live backend, or load provider credentials.

```sh
cargo test --locked --release --manifest-path crates/agent-terraform/Cargo.toml \
  profile_64_reviewed_plans -- --ignored --nocapture
```

A terminal no-effect decision can settle after unrelated state advances.
The adapter still requires the exact workspace and lineage, the original
operation and review proof, and compatible ownership at the target. The
resource must be absent for a create or remain the exact drained resource
for a destroy. Applied proofs remain bound to the exact resulting state.
