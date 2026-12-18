# Direct cloud instance adapter

`Cloud` implements the managed capacity ledger's adapter interface against
typed cloud instance API operations. The operator supplies an immutable
account, region, image ID, approved machine types and cost schedule in
`Definition`. `Definition::provider()` carries the same policy digest and
cost limits into the ledger. Create and resize require a live provisioning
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
inventory observations from definitive operation settlement. Use the
returned absolute deadline for all network work. A deadline discards late
evidence and leaves the ledger pending for a read-only reconciliation.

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
