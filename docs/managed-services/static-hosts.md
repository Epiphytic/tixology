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

## Place work before waking a session

A wake notification tells the supervisor to check Tix. Keep the model
asleep while checking the current task, session and local capacity.
Each host can reserve its own resources. Only Tix can settle a race
between hosts for the same task.

Set a mandatory `project.host` field in the eligibility policy. Give the
attestor a trusted mapping from host IDs to enrolled host public keys.
Attest a separate session key for each assignment, with the host public
key as worker. Scope its grant and attestation to the intended branch.
The host label must come from the trusted enrollment. Never let an
applicant choose its own host identity.

| Constraint | Operator and supervisor behavior |
|---|---|
| Required or same host | Pin the one eligible host in the task requirements. |
| Dedicated | Pin one host and reserve its entire enrolled budget. |
| Independent reviewer | Exclude the builder host from the allowed set. Require independent reviewer identity and grant lineage in the review workflow. |
| Sticky or preferred | Prefer the specified host among eligible candidates. Keep alternatives in the allowed set. |

Dedicated work requires the full enrolled budget to be available.
Refuse a smaller capacity report even on an idle host. Reserving only
the advertised amount could let another task share the host after a
later capacity increase.

For OS-sensitive work, require the OS in Tix and check the enrolled OS,
architecture, runtime and sandbox locally. Refresh signed capacity after
a host generation change. Keep quarantined assignments on hold.

Use the placement assessment to report the reason for a refusal. Before
submitting an exact claim, atomically persist the pending reservation and
registry checkpoint. Keep the operation ID, task version, grant, prior
generation and session signer stable across retries. Treat a lost reply
as uncertain. Preserve the reservation and replay the same request
with `Placement::replay_pending`. Restore the original checkpoint and
pending entry together. The adapter must verify that this entry is
still pending through `is_pending`. The supervisor serializes writers.
A refusal on replay leaves the slot held because the first request may
have succeeded. Only a definitive refusal of the initial request permits
release without reconciling a lease. If a pre-dispatch check fails
after persistence, reconcile the saved entry before reusing the slot.

Store accepted receipts privately. They contain lease tokens. Persist
the acceptance and recheck connectivity, eligibility and freshness
before handing a wake permit to the launcher. If persistence fails,
stop scheduling and reconcile the checkpoint with the broker.

## Exercise claim contention

```sh
for host in native workerd
do
  PYTHONPATH=crates/native/scripts uv run --with rdflib==7.4.0 --with cryptography python -B qa/claim_eligibility.py --host "$host"
done
```

The signed broker fixture races two independently attested session keys
against one protected task. It checks winning receipt replay and the
eligibility of the same-host follow-up and the separate reviewer.
On macOS ARM64 the two concurrent claims took 77.0 ms on native SQLite
and 17.9 ms on local workerd. These times include request signing.
