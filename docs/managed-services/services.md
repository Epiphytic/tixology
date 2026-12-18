# Run deterministic services

Use the service executor to authorize and record work that can run
without a coding session. The supervisor owns the registry, clock,
current grants and storage. An adapter performs each external action.
The library does not grant access to a network, provider or executable.

## Register a service

Give each operation a stable ID. Bind it to a type, a digest of its
approved definition and the key that signs its callbacks. Keep endpoint
URLs, executable paths and credentials in operator configuration.
Reject a request if the local definition no longer matches the digest.
Treat a change to a destination or executable as a new definition.

Retain the original registry and its public verification keys until every
held attempt is reconciled. A change to the registry digest prevents
recovery with the replacement registry. Keep the original registry
available for verification. Use live grants for any new dispatch.

Use a separate [journal](journal.md) for each command stream.
Persist the stream identity and latest confirmed watermark separately
from the database. Keep signing keys outside the journal.

## Run a scheduled operation

1. Encode the intended action and its earliest start time using the
   selected registry. Sign the bound payload. Allow time after the
   earliest start for the executor to claim the work before the grant and
   command expire.
2. Admit the command with current [authority](authority.md). At the due
   time, check live authority again and claim the effect. Dispatch only
   after a new claim succeeds.
3. Give the adapter the operation and attempt identity. Require a
   corresponding result from the configured callback signer. Verify
   the result before confirming the effect.
4. After a timeout, inspect the original attempt. If the service already
   completed the work, confirm its result. If the evidence is incomplete,
   leave the attempt on hold. Retry only after verifying absence of
   the original effect and recording that decision in the journal.

## Resume a nested workflow

Keep the original [workflow bundle](workflows.md), its pin, and the
instance snapshot in trusted storage. Restore the child stack and
deadline from that snapshot. Use the same logical operation ID when
recovering the same transition. A timer can advance a workflow while
the result of an external attempt is uncertain. Resolve that attempt
before starting another one.

## Choose the required permission

The registry accepts at most 128 entries. Use IDs of up to 128 ASCII
letters, digits, underscores or hyphens. The action selects a registered
definition by kind and ID. Set `not_before` in Unix milliseconds or use
zero for immediate dispatch.

| Registered action | Required permission |
|---|---|
| Tix action | Configure |
| Local process, approved HTTP integration, timer or child workflow | Execute |
| Session | Lifecycle |
| Provider | Provision |
| Human approval request or notification | Message |

An approval request asks for a decision. The reviewer must still supply
an authorized decision. When a registration specifies a callback key,
use `confirm_callback` and check the signature over the command, attempt,
result and receipt envelope. For local confirmation without a key, the operator supplies
a trusted proof verifier. Keep the verifier free of I/O.

## Exercise crash recovery

```sh
cargo test --locked --manifest-path crates/agent-services/Cargo.toml
```

The service fixture starts a separate process with a scheduled command.
It writes a signed result to disk and exits before confirming the effect.
Recovery checks the original attempt and confirms the saved result twice
with the same delivery identity. The fixture checks that the effect was
performed once. A separate workflow test restores a nested timeout and
checks that early timers and cyclic child calls are rejected.

Use `Executor::start_registered_child` to start the registered root
with a fresh claim. The signed actor supplies the initiator. Restore
only snapshots matching the registered root name and catalog digest.
Keep each snapshot within 64 KiB.

On macOS ARM64 with Rust 1.100.1, 25 consecutive runs of the compiled
service integration test took 4.542 seconds in total. Median elapsed
time was 181 ms and the maximum was 216 ms. To repeat the workload,
run the test executable printed by the following command 25 times.

```sh
cargo test --locked --manifest-path crates/agent-services/Cargo.toml --test service --no-run
```
