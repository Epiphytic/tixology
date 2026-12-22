# Capacity provider conformance

The scheduler can use permanent hosts on their own. A deployment can also
register one or more managed providers. Each must supply a reviewed
definition, an authenticated transport, and a provisioning identity. The
qualification uses a local SQLite ledger, signed requests, and disposable
transport fixtures. It never contacts a cluster, cloud account, hypervisor
or Terraform backend.

## How to read the matrix

The ledger enforces project, generation, provider, recipient, operation and
grant checks before dispatch. A reservation charges capacity. Managed
capacity also needs signed host enrollment before the scheduler can use it.
The [combined test](../../qa/provider-conformance/tests/matrix/optional.rs)
keeps the permanent host reserved while each adapter loses a reply. It
checks cancellation, restart and non-execution evidence for Kubernetes,
local VM and Terraform, and cleanup of a late cloud instance. The linked
provider tests below separately exercise successful enrollment, drift and
teardown using each transport.

| Provider | Reservation and enrollment | Drift or lost reply | Cancellation and teardown | Unsupported operations |
| --- | --- | --- | --- | --- |
| [Static](../../crates/agent-provider/tests/provider.rs) | Prefer an eligible idle host. Bind its configured identity. | Require the same host and borrower at drain inspection. | Release the reservation after verified drain. Preserve the permanent host. | No create, resize or destroy. |
| [Cloud](../../crates/agent-cloud/tests/cloud.rs) | Call `Cloud::reserve` to check approved sizes. The generic ledger checks budget and lacks machine size rules. Bind enrollment to the returned instance. | Look up the original token. A foreign ID or a missing inventory entry cannot settle a mutation. | Wait for proof of the pending result. Delete only the exact drained instance. | Resize requires explicit support and an approved size. |
| [Compute Engine](../../crates/agent-cloud/tests/gcp.rs) | Match the project, zone, image, machine type and subnet before enrollment. | Match the insert operation to its request ID and the immutable instance ID. Keep ambiguous results pending. | Set deletion at expiry. Require operation evidence for the exact instance. | No resize or early deletion by instance name. |
| [Kubernetes](../../crates/agent-kubernetes/tests/lifecycle.rs) | Bind the reviewed Pod manifest, independent grant and enrollment to a single UID. | Reject replacement UIDs even when the name matches. Reconcile using the original operation. | Revoke the worker scope and verify it stopped. Delete only with UID and resource version preconditions. | No resize or transfer of a claim to a replacement Pod. |
| [Local VM](../../crates/agent-localvm/tests/vm.rs) | Pin the image, exports and isolation. Require guest readiness and independent enrollment. | Recover by boot token across restart. Hold a guest with changed isolation out of service. | After verified drain, recheck quiescence and exact guest identity. Confirm disposal of both guest and overlay. | No resize, inherited home exports or host networking. |
| [Terraform](../../crates/agent-terraform/tests/plan.rs) | Require a separate signed plan review before applying under the workspace lock. Enroll the resulting resource. | Read the original completion and locked state. Check lineage, serial, digest and ownership. | Reconcile first. Require a separately reviewed deletion plan and a fresh drain check. | No resize, replacement or unrelated plan changes. |

The [Compute Engine guide](gcp.md) describes the separate live check.
The combined test uses the generic cloud fixture.

## Recovery rules

- Treat planning as a list of candidates. A matching capability and enough
  budget do not guarantee that an adapter will accept the requested size
  or that a provisioning window is still open.
- Cancel unused reservations. A cancelled shortage identifier cannot be
  reused. For a different attempt, obtain a new grant as needed and reserve
  under a fresh shortage identifier.
- If a dispatch might have occurred, keep the reservation charged. Issue a
  new signed `Reconcile` for that shortage. The ledger observes the pending
  operation without repeating it. A resource discovered after cancellation
  must be cleaned up and cannot enroll.
- Retain the original operation key until the transport proves settlement.
  [Cloud recovery](../../crates/agent-cloud/tests/cloud/reconciliation.rs)
  checks permanent non-execution before relying on a second inventory read.
  Terraform permits unrelated state advances for a permanently fenced
  operation with no effect. Applied plans require exact resulting state.
- Discard late responses. The [Kubernetes deadline tests](../../crates/agent-kubernetes/tests/deadlines.rs)
  cover a successful create whose reply arrived too late. A later observation
  finds the same Pod.

## Reproduce

Run these commands from the checkout root. The first invocation exercises
only static capacity. The second uses the optional adapters. The loop runs
the detailed transport and ledger tests, including ownership mismatches and
interrupted operations.

```sh
set -e
matrix=qa/provider-conformance/Cargo.toml
cargo test --locked --manifest-path "$matrix" --no-default-features --test static
cargo test --locked --manifest-path "$matrix" --all-features
for provider in provider cloud kubernetes localvm terraform
do
  cargo test --locked --manifest-path "crates/agent-$provider/Cargo.toml"
done
```

A passing run establishes the behavior of the ledger and adapters under the
stated transport contracts. Before enabling any real provider, verify its
credential isolation, deadline enforcement, atomic ownership checks and
terminal evidence against the intended backend.
