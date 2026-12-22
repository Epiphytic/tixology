# Direct cloud instance adapter

`Cloud` implements the managed capacity ledger's adapter interface against
typed cloud instance API operations. The operator supplies an immutable
account, region, image ID, approved machine types and cost schedule in
`Definition`. `Definition::provider()` carries the same policy digest and
cost limits into the ledger. Use `Cloud::reserve` before provisioning so a
signed shortage cannot reserve an unsupported machine size. The
`max_total_cost` limit covers concurrent reservations and allocations,
including unresolved effects. It does not limit cumulative provider spend.
Create and resize require a live provisioning
window and set a fixed instance expiry. Resize is optional. For production
wiring, images and ownership metadata must be immutable in the provider,
and the provider must support enforcing instance expiry.

The adapter passes the ledger's operation key to the create, resize and
delete paths as the API idempotency token. The request carries the exact
enrollment key and ownership fence. A lookup of an ambiguous create uses
that original token. The response must contain the same immutable token
and approved placement. An instance becomes available only after the
ledger applies the signed host enrollment and verification. Lookup uses
exact token or instance identity. It does not treat an inventory miss as
terminal evidence.

Delete and resize first check the exact owned instance and its drain state.
The configured transport must compare that ownership and exact native ID
atomically when applying a mutation. The transport separates current
inventory observations (`Evidence::Instance`) from definitive completions
(`Evidence::Applied`) and terminal absence. The absolute deadline covers
preflight, dispatch, and response processing. An expired call discards late
evidence and leaves the original token pending.

A preflight timeout can happen before resize or delete is sent. A missing
or unknown token cannot clear that pending operation. The provider must
report `Evidence::NotExecuted` for the exact lookup only after it proves
the token never took effect and permanently fences it against execution,
including delayed requests. This requires an authoritative provider
guarantee and cannot be inferred from current inventory or elapsed time.
The adapter then reads the exact current precondition under the same
deadline. Resize and delete require the original drained instance and
size, or provider-confirmed terminal absence of that exact instance, such
as after expiration. Create requires provider-confirmed terminal absence for the original
create token. A definitive operation lookup proving the exact resource is
gone can also settle to absence. A foreign instance, failed precondition,
inventory miss, or timeout keeps the ledger pending and the charge held.
Reconciliation performs lookups only and never dispatches a mutation.

`CloudApi` connects the ledger to a provider. Use the simulator for
offline tests. See the [Google Compute Engine guide](../../docs/managed-services/gcp.md)
for the GCP adapter and the read-only `tix-gcp` command. The simulator
budget policy applies only to the simulator. Keep provider credentials
out of ledger records, instance metadata and Tix comments.

Run the offline release profile with:

```sh
cargo test --locked --release --manifest-path crates/agent-cloud/Cargo.toml \
  profile_64_cloud_reconciliations -- --ignored --nocapture
```

## Qualify a development worker without a provider account

The [isolated worker procedure](../../docs/managed-services/elastic-worker.md)
boots an ARM64 guest locally. Its provisioning principal, region, costs and
expiry are simulator inputs only. The controller must verify the image
before sending any work. Separate model access remains disabled.

The simulator uses a private `BudgetLedger` in addition to the capacity
ledger. Example policy in [budget tests](tests/budget.rs) allows two machines,
a 30 minute maximum lifetime, five idle minutes and daily ceilings of USD 10
for infrastructure and USD 20 for model use. Values use integer millionths
of a dollar. The policy pins `simulator`, `dev-simulator`, the approved
region, machine types and image, the provisioner and the `egress-none`
capability. Each request has a separate guest public key.

Reserve both costs before dispatch. Reuse the same token for reconciliation
after a timeout. Keep the budget file and guard under a trusted private
directory. A new process can reopen it under the same policy and call
`sweep` after a controller crash. The sweep inspects the immutable token and
checks the exact instance, fence and placement before attempting deletion.
An undrained or ambiguous instance retains capacity. Unsettled costs carry
across UTC midnight. A kill switch stops new admission. Continue reconciling
until evidence proves terminal state and final costs are available.

No recurring sweeper is installed by these tests. Deploying a live adapter
requires a separate reviewed development identity, provider-enforced expiry,
spending policy, egress rules and independently scheduled monitoring. The
example ceilings grant no permission to spend.

## Run the isolated instance API

Run `cargo test --locked --manifest-path crates/agent-cloud/Cargo.toml --test simulator`
from the repository root. [The fixture](tests/simulator.rs) creates private
SQLite stores and uses a manual clock. It never contacts a cloud service.

1. Initialize the provider and budget ledgers. Pass their paths and policies
   and a private 32-byte access key to `Simulator::create_store`. Reopen with
   `Simulator::open` using the same key and ledgers. Use `advance_to` to move
   the clock forward.
2. Reserve a generation with a signed demand. Use the signed create
   authorization's `operation_key()` as the budget request token and the
   reservation fence as owner. Dispatch through the provider ledger.
3. Reconcile lost replies by token. A timeout can leave an instance pending.
   Test late delivery with `Fault::DelayCreate` and `deliver_delayed`. Keep
   the hold until cancellation or deletion is confirmed. Only use
   `enrolled_instance` after signed enrollment.
4. Drain before deleting. After a lost delete reply, reopen and look up the
   exact operation before settling costs. The simulator cannot establish
   real provider identity, egress restrictions or billing behavior.

## Qualify simulated capacity without a provider

After caching the locked dependencies, run the test offline. On macOS
the following command also denies network access to subprocesses.

```sh
CARGO_NET_OFFLINE=true sandbox-exec -p '(version 1) (allow default) (deny network*)' \
  cargo test --locked --manifest-path crates/agent-cloud/Cargo.toml \
  --test simulator bounded_burst_survives_restart_and_returns_to_zero -- --nocapture
```

Start with empty stores. Admit one cold allocation and reuse capacity at
the provider ledger without another create or budget reservation. Run a
synthetic local edit in a separate process and verify the artifact using
an independent review key. Admit a second constrained instance. The third
reservation must fail at the configured ceiling of two. Lose a delete
reply and reopen all three stores. Reconcile using the same operation key.
Confirm the other instance remains active until expiry. Drain to zero and
check the final costs. A delayed cancellation must settle without usage.

Three local runs measured 73.04–75.93 ms for cold creation and enrollment,
5.57–5.66 ms for warm reservation, 12.92–13.37 ms for edit and review
and 15.68–16.64 ms for restart reconciliation. Total time was
564.88–581.18 ms. Peak reservations were two infrastructure and six model
microdollars. Both estimates remain held after deletion until the
fixture reports its actuals. The final simulated charge was two infrastructure and zero
model microdollars. No real resources or money were used.

Warm reservation measures ledger reuse only. The shell process runs on
the test machine. These results cannot establish VM isolation, network
policy, model quality, live billing or physical disk deletion. Leave live
provisioning disabled until separate provider qualification.
