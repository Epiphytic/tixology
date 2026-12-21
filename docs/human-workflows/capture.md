# Capture one idea

For a new idea, persist a random operation ID, title, origin, project and
signer in the caller's local outbox before attempting any network writes.
Use the same operation ID for all attempts to save this idea. A second
idea with an identical title needs its own ID.

```rust,ignore
let capture = tixology_cli::human_capture::Capture::new(&operation_id, &title)?;
let receipt = capture.apply(|method, route, body| {
    signed_request(method, route, body)
})?;
```

The callback signs each project-relative request with the same identity
and returns the HTTP status and decoded JSON, including for 4xx responses.
Return `Error::Offline` on an ambiguous transport result. Bind this callback
to the original project and signer on retries. Capture needs task read
and write scope. It does not grant permissions, change acceptance, or
claim work. Read-only users cannot create records.

Operation IDs are project-global. A different writer using the same ID and
title in the project can recover the same capture subject to normal access
checks. Keep IDs unpredictable and never derive them from titles.
The operation ID determines the outcome and scope IDs. Capture creates a
task under `/task/` with the supplied title, an unscoped outcome in
`document.planning_maturity`, and `document.capture.scope_id`. The child
under its `scope/` path is an executable action titled “Scope this outcome”.
Its `document.capture.outcome_id` points back to the outcome. The outcome
depends on the child. Only invoke capture for a new idea. Executable
actions are created directly, without recursive capture.

## Retry and recovery

The operation consists of separate signed writes. A crash can leave a
partial subtree. Even before the edge exists, [planning maturity](maturity.md)
excludes the outcome from execution. Deploy maturity support to every
dispatch host before enabling capture. A child can become visible before
the parent edge is recorded.

A write returning HTTP 408 or 5xx may have committed. The client reports
`Error::Offline` for those outcomes. After a timeout, lost reply or crash, recreate the capture from the
saved input and call `apply` again. It reads the nodes, creates missing
ones and verifies the dependency through the signed graph view. Existing
estimates, priority and unrelated document fields are never rewritten.
Clear the outbox entry only after a receipt containing both IDs arrives.

An intact graph and valid planning metadata allow replay even when maturity
has advanced. Repair requires both nodes to remain in their initial states.
On a mismatch in title, identity, path, lineage or invalid planning metadata,
inspect the existing tasks. An intervening edit may have advanced the
work. Capture will not roll it back. A truncated graph without positive
edge evidence also requires inspection. These checks support retries
between cooperating clients. They cannot prevent a concurrent authorized
writer from changing or removing a record independently.

## Verification

With `TIXOLOGY_TEST_URL` pointing to a disposable test server, run
`cargo test --locked --manifest-path qa/Cargo.toml --test human_capture`.
Use the native and worker fixtures in `qa/run.py`. The tests use the public
fixture identity. They race three clients, drop a request and interrupt
after each committed write, then check the graph, lineage, authorization,
readiness and estimate preservation.
