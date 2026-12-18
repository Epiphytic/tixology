# Static host enrollment

The [host registry](../../crates/agent-host/) evaluates signed records for
permanent hosts. It makes local reservations. It does not create accounts,
install runtimes, launch processes or power off machines.

## Establish identity

Start with the project and its trusted operator public key. The operator
signs a host definition with a unique ID, dedicated account and host
public key. Verify the account, isolation mechanism and installed runtime
versions on the host before signing. These declarations are policy inputs.
A signature proves who made a declaration. It cannot verify an installation.

Set the operating system, architecture, permitted operations, sandbox
support, runtime versions, capabilities and maximum slots, CPU and memory.
Allow only operations the operator intends to use. Automatic shutdown
and replacement have no representation in this protocol.

## Use capacity

The enrolled host signs its **total** schedulable budget, including work
already reserved. Reports expire within 60 seconds. They must belong to
the active generation and advance the capacity sequence. A total above
the enrolled maximum or below existing reservations is refused.

Supply trusted time in milliseconds. Use `available` for a snapshot and
`admit` to check the requirements and reserve capacity together. Each
live work ID can hold capacity on only one host in the project. Keep
the returned revision with the work ID. Releasing an old reservation
requires its matching revision. A successful admission does not prove
that a launch succeeded. Reconcile interrupted effects with the
[operation journal](journal.md).

## Remove or return a host

| Signed operator action | Precondition | Result |
| --- | --- | --- |
| Drain | Ready | Stop new reservations and let existing work finish. |
| Maintain | Draining and idle | Keep the host out of service. |
| Return | Draining or in maintenance, idle | Start a new generation and wait for a fresh host report. |
| Retire | Draining or in maintenance, idle | Retain the identity and reject future admission. |

A capacity report cannot reverse an operator action. Retirement is final.
The operator manages the physical machine separately.

## Recover the registry

Persist an operator-signed checkpoint and protect the matching revision
and digest independently. Serialize writers and update the trusted anchor
before acting on a new reservation. If either record is missing or
inconsistent, suspend admissions and reconcile with the operator. Never
derive a replacement anchor from an untrusted backup.

## Verify locally

```sh
cargo test --locked --manifest-path crates/agent-host/Cargo.toml
cargo test --release --locked --manifest-path crates/agent-host/Cargo.toml profile_registry_limits -- --ignored --nocapture
```

The permanent macOS arm64 and Linux x86-64 hosts are signed test fixtures.
On an Apple M5 Max the profile used 64 hosts and 4,096 reservations.
The 400,097-byte checkpoint restored in 3.64 ms. The 99th percentile
was 74.4 µs for enrollment, 63.1 µs for capacity updates and 2.21 µs
for admission. These timings cover the local evaluator.
