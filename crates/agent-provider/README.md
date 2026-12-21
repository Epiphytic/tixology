# Managed capacity providers

`Ledger` coordinates controllers sharing one local, private SQLite database.
`discover` exposes the configured capabilities and provider limits. `plan`
returns an ordered list of providers with matching idle capacity or headroom.
`reserve` rechecks the choice under a bounded SQLite IMMEDIATE transaction.
Static capacity and released, enrolled managed capacity sort before fresh
procurement. The caller obtains the grant for the selected provider before
reserving. Each project shortage is an immutable allocation identity.

Use an operator-signed managed Provision grant and a provisioning identity's
signed `Intent` for each operation. The grant may cover one action or all
Provision actions on a single provider. The ledger binds the project,
generation, provider, intent, recipient, and action. Revocations and accepted
nonces survive reopen. The trusted supervisor supplies current time and
authoritative revocations. Treat the private database and its WAL as trusted
state. All controllers must use the same ledger and exact policy. Separate
databases give no cross-controller coordination or rollback protection.

Managed resource flow:

1. Reserve and charge the quoted integer cost (`unit_cost * units`) and one
   concurrency slot before creating capacity.
2. Call `provision` once for create. The adapter receives the immutable fence,
   pinned connector definition digest, and operation idempotency key.
3. Supply a signed enrollment from the expected host key tied to the exact
   connector-native resource identity. Verify before treating the allocation
   as usable. A new attestation from the same resource and host can extend
   enrollment after expiry. Renewal keeps the current lifecycle state and
   cannot revive a cancelled allocation.
4. Drain, then reconcile authoritative proof of quiescence before resizing,
   destroying, or releasing. Release returns an enrolled managed resource
   to the idle pool while the enrollment remains valid. Reused-host drain
   inspection includes the borrower fence and authorized principal/grant,
   plus the original managed owner fence and native identity or an explicit
   static host reference.
5. On a lost result, use a new signed `Reconcile` action. The ledger calls
   only `Adapter::observe`. Pending effects stay charged through timeout,
   cancellation, expiry, and controller restart. Cancelled late arrivals are
   recorded for cleanup and cannot enroll.

A connector is trusted code pinned to one provider and immutable definition.
It must check the fence against provider ownership metadata and use the
operation key for idempotency. An authoritative absence observation must
guarantee that the same operation cannot create resources later. Empty lists,
transport errors, and inconclusive polling must return no observation.
Represent native immutable IDs as bounded safe identifiers (normalize or hash
provider IDs when necessary). Use a dedicated scoped identity for the cloud
API, Kubernetes tenant, VM controller, or reviewed Terraform plan. Private
credentials belong inside the connector and are never part of a ledger
record or effect request. Static capacity can be acquired, drained after
proof, and released without an external mutating operation. No production
connectors are included in this crate.

The ledger bounds retained shortages at 1,024 and simultaneously unexpired
accepted requests at 16,384. Expired nonces can be reclaimed after the
durable clock advances. Revocations are permanent and bounded at 16,384.
Overflow durably blocks further mutations. Preserve the ledger and stop
provisioning for operator reconciliation. Resetting the ledger would discard
ownership and authority fences.
Run the representative 256-reservation workload with:

```sh
cargo test --locked --release --manifest-path crates/agent-provider/Cargo.toml \
  profile_256_reservations -- --ignored --nocapture
```

Connectors may reject an unapproved typed effect before it becomes pending
using the pure `Adapter::accepts` hook. Network operations run after SQLite
commits the intent. The ledger passes the current trusted time and a bounded
call budget, and discards responses that arrive after that budget. The
connector transport is responsible for honoring the deadline during I/O.
A declared provider expiry also bounds the host enrollment.

A definitive absence during exact managed drain inspection tombstones the
owned resource. If the inspection belongs to a borrower, it tombstones both
the borrower and the original owner in one transaction. Static inventory
cannot be tombstoned by a connector reply.

See the [provider conformance matrix](../../docs/managed-services/provider-conformance.md)
for per-provider recovery rules and reproducible checks.

## Reserve a slot in a reusable environment

Register a verified environment with `Ledger::register_environment`. Use
its immutable physical identity as the ID. Include the project, trust
domain, image digest, engine, platform, toolchain, policy and dependency
digest in its compatibility record. The same registration can be
replayed while the environment is active. Retirement is permanent.

Use the accepted pool binding's work ID and
`Binding::environment_generation` as the assignment identity for
`reserve_environment`. Verify the live claim before granting access.
Each reservation requires the environment's recorded generation and
exact compatibility. A retry of a live reservation returns the same
slot and lease. A completed reservation cannot be resumed or transferred.

The environment and the assignment have separate lifetimes. Finish
assignment cleanup before calling `release_environment` with its exact
lease. A stale or duplicate release has no effect. Retire only when all
slots are empty. Retirement closes admission before physical removal.
Clock expiry alone does not release a slot.

The ledger allows 256 active environments, up to 64 slots per environment,
and 8,192 active reservations. Retirement and release free active capacity
in the same transaction that records a permanent replay guard. Those
guards use indexed tables and grow with use. Include them in the provider
database backup and monitor disk usage. Capacity and storage errors
leave existing custody intact.

Use the same canonical ledger path for every controller. The ledger
assigns a lock domain to each registered environment. A slot lock
serializes its release and effect calls across processes. A concurrent
operation on the same slot can return `Busy`. Retry after checking the
original receipt and operation outcome. If a controller exits, the OS
releases its lock. Use the durable receipt to reconcile the effect.

The private ledger directory can contain up to 16,384 slot lock files
for each ledger. Domains are reused after retirement. Keep lock files
in place for the life of the ledger. Replacing an active lock file can
let two controllers operate on the same slot.

### Release a managed warm slot

Use the accepted pool binding to derive the provider cleanup binding. The
operator signs this binding with the exact environment, generation, slot,
assignment, host and Tix claim. Pin it before running the assignment.
The provider records the execution attempt before invoking the runtime.
This record prevents a second attempt after a failure or restart.

Keep the raw output digest with the durable handoff. After revocation and
activity settlement, sign a recovery-only request for that digest. Use it
to reconcile the existing runtime cleanup. It does not release capacity.
The host and operator then sign the final cleanup evidence. The provider
verifies the same output digest, rechecks cleanup, and commits the release
and replay receipt together. The separate pool settlement keeps its own
signed proofs. A pool transition cannot free provider capacity.

If the provider never recorded an execution attempt, the operator and
host can prove revocation, activity settlement and resource absence in a
never-started cleanup request. If a recorded attempt has uncertain output,
hold custody for reconciliation. Ordinary release remains available for
prior reservations without a cleanup pin.

An attempted assignment with uncertain output can be abandoned only after
the operator and host sign its exact claim and guest owner. Abandonment
quarantines the entire guest before checking its disposal. No new
reservations are admitted while disposal is uncertain. A verified disposal
retires the guest generation and releases the assignment in one transaction.
An absent response cannot prove disposal. Other live reservations on the
guest must settle before terminal retirement. If several simultaneous
attempts remain uncertain, hold the guest for manual reconciliation of
all affected leases.
