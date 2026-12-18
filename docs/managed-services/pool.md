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

On Apple Silicon the warm debug test took 0.64 seconds, with 0.72 seconds
wall time and 50,200,576 bytes peak resident memory. Nine concurrent
requests competed for eight slots. Eight received exact admissions.
The test checked the release proofs before scaling back to zero. The
same test took 0.27 seconds or less as part of the three pool tests on
Ubuntu ARM64. These fixtures use disposable keys and an in-process broker.
