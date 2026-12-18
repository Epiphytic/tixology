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
   as usable.
4. Drain, then reconcile authoritative proof of quiescence before resizing,
   destroying, or releasing. Release returns an enrolled managed resource
   to the idle pool while the enrollment remains valid.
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

The ledger bounds retained shortages at 1,024 and accepted signatures and
revocations at 16,384 each. It fails closed when those limits are reached.
Run the representative 256-reservation workload with:

```sh
cargo test --locked --release --manifest-path crates/agent-provider/Cargo.toml \
  profile_256_reservations -- --ignored --nocapture
```
