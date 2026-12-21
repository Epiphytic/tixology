# Scale an enrolled host

A supervisor uses one [pool writer](../../crates/agent-pool/README.md) per
host. Keep the signed registry checkpoint and the independent monotonic
anchor available across process restarts. Provision the broker, the host
cleanup signer and the operator signer separately. Never restore the
anchor from a backup of the pool directory.

Call `scale` within the configured minimum and maximum. Read `status` with
the trusted clock before deciding how many assignments to admit.

| Counter | How to interpret it |
| --- | --- |
| installed | Total logical slots across idle, cooling, busy and held states |
| idle | Available subject to placement, model and rate checks |
| cooling | Released slots waiting for the cooldown deadline |
| busy | Accepted assignments under active supervision |
| held | Pending claims and assignments awaiting reconciliation |
| waiting | Unexpired queued tickets, independent of installed capacity |

When shrinking the pool, keep enough slots for every reservation. Scaling
down and back up preserves the cooldown. Named identities survive scale
changes. Issue fresh grants and session keys for each assignment, even
when reusing a logical slot. Only the broker can revoke credentials.
The pool requires signed evidence of revocation and host cleanup before
reuse. A successful restart alone cannot authorize reattachment.

## Reproduce the capacity check

Run from the repository root with Rust 1.100.1.

```sh
manifest=crates/agent-pool/Cargo.toml
cargo test --locked --manifest-path "$manifest"
/usr/bin/time -lp cargo test --offline --locked --manifest-path "$manifest" \
  --test pool concurrent_pickups_stay_within_host_budget_and_scale_to_zero -- --exact
```

On Apple Silicon the warm debug test took 0.79 seconds, with 0.90 seconds
wall time and 50,429,952 bytes peak resident memory. Nine concurrent
requests competed for eight slots. Eight received exact admissions.
The test checked the release proofs before scaling back to zero. The
same test took 0.32 seconds or less as part of the three pool tests on
Ubuntu ARM64. These fixtures use disposable keys and an in-process broker.

## Select the isolation level for an assignment

A project can require a minimum isolation level for a tix. Configure
`environment.isolation` as a mandatory field in the project eligibility
policy. Use the following field definition.

```json
{
  "type": "label",
  "matching": "any",
  "mode": "mandatory",
  "allowed_values": ["process", "worktree", "container", "vm"]
}
```

Specify one minimum in the task document. For example, this tix requires a
container or a VM.

```json
{"execution_requirements": {"environment.isolation": "container"}}
```

The service checks the trusted worker evidence. A worker cannot satisfy
this requirement with a preference or a self-reported label. The field
does not start a container or a VM.

Use a version 1 project template with the host policy resolver. For
example, this template requires a fresh worktree for trusted project work.

```json
{"version": 1, "minimum": "worktree", "allow_sequential_checkout": false}
```

See [local configuration and measurements](warm-capacity.md).
Call `AssignmentPolicy::resolve` before allocation. Supply the template,
the operator, worker and secret restrictions, the accepted task requirements,
the trust relationship and the supported isolation levels. The strongest
requirement applies. Work from mutually untrusted sources requires a VM.
Reject the assignment if the selected level is unavailable.

For sequential reuse of a checkout, the template must permit
`allow_sequential_checkout`. The host must also request `process`.
A higher minimum still applies. A worktree separates files in a checkout.
It does not isolate processes or credentials.

For trusted work, the resolver returns `None` if there is no template,
request, or minimum from the operator, worker, secret or tix.
Keep the existing allocation procedure in this case.
Always issue a new assignment identity and a new engine session.
