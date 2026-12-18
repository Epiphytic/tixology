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

`CloudApi` is the provider-specific transport boundary. This crate ships
the operation mapping and policy checks, with a simulated API for tests.
No network client, credential discovery, background teardown, or vendor
integration is included. Credentials live inside a future transport
implementation and are never passed into ledger or instance metadata.

Run the offline release profile with:

```sh
cargo test --locked --release --manifest-path crates/agent-cloud/Cargo.toml \
  profile_64_cloud_reconciliations -- --ignored --nocapture
```
