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

## Qualify two disposable Dev hosts

Use an empty, separately bootstrapped project. Do not change the policy
of a project with live leases or protected workflows. The following
procedure uses trusted NAT and two independent guest OS accounts. Network
isolation between adversarial tenants is outside this test.

1. Create two Ubuntu 24.04 aarch64 guests with no mounts, no SSH agent
   forwarding, one CPU and 1024 MiB each. Use dedicated unprivileged
   accounts `tixbuild` and `tixreview`. Enable lingering in each guest and
   check `loginctl show-user "$USER" -p Linger` as the service user.
   Verify the supervisor can create namespaces. In the tested guests the
   privileged provisioner could create a network namespace. The service
   users could not create unprivileged user namespaces. Do not advertise
   that capability to workloads.
2. Verify the actual installed runtime and digests. Generate a distinct
   host key and two fresh session identities inside each guest. Export
   only public keys. Use a separate operator key for offline enrollment.
   Keep the two parent directories private, canonical and under operator
   control, outside the guests. Protect the anchor independently of the
   checkpoint. The output directory and anchor file must be new.
3. Build the helper in a trusted checkout and run it with the enrollment
   secret supplied only to the create process. Pin the operator public
   key from independent configuration. Verify before installation and
   after every restart. On incomplete creation, stop and inspect the
   records. Never overwrite or regenerate an existing authority anchor
   from the bundle.

```sh
cargo build --locked --manifest-path crates/agent-host/Cargo.toml --example qualification
q=crates/agent-host/target/debug/examples/qualification
TIXOLOGY_SECRET_KEY="$enrollment_secret" "$q" create "$project" codex 0.178.0 \
  "$build_pub" "$review_pub" "$bundle" "$anchor"
"$q" verify "$project" "$operator_pub" "$bundle" "$anchor"
```

4. Transfer only the matching `ms06-build/lifecycle-policy.json` or
   `ms06-review/lifecycle-policy.json` into the corresponding private
   service root. Follow [listener installation](agentd.md). Initialize
   lifecycle state before starting. Wait for socket readiness after
   start. The operator checks the external anchor. The daemon reads only
   its own policy.
5. Confirm revision zero and an empty queue. Using the deployment epoch
   outside the worker accounts, install a version 1 eligibility policy
   with expected revision zero and one mandatory label field
   `project.host`, matching any of `ms06-build` and `ms06-review`.
   A delegated project grant alone cannot administer this policy.
   Create two ordinary assignments per role, each with its role's exact
   host requirement. Issue independent expiring nondelegable read and
   claim grants for the host and sessions on their own role subtree.
   Add write for sessions recording evidence. Attest each session using
   the actual enrolled worker, branch and host label.

```sh
tix eligibility-policy register-session "$session" --worker "$worker" \
  --branch "$branch" --policy-revision 1 --ttl-seconds 2400 \
  --capabilities "{\\"project.host\\":\\"$host\\"}"
```

6. Confirm each identity sees only its two assignments. Refuse cross-role
   claims. Start a bounded transient user service with `systemd-run --user`
   and exit the launching shell. Have it notify the listener, claim,
   create and test one local artifact, post its digest and generation in
   a signed comment and complete. Transfer only the artifact to the
   independent review guest. Recompute its expected result and digest,
   record one signed decision and complete the review task. A missing
   reviewer leaves work waiting. Never substitute the builder.
7. Interrupt a claim on the second task before writing the artifact.
   Stop the worker and reconcile the outstanding generation. Restart
   the listener. Pause and stop with the [recovery companion](agentd.md).
   In the disposable guest only, supervise an intentionally unhealthy
   candidate that reports recovery format 1 but exits before serving.
   Require a rollback record, unchanged prior digest and no pending swap.
   Start and resume, verify the anchor, revoke the interrupted attestation
   and check that the old token cannot renew or complete. Run the second
   assignment with a fresh session and require a different opaque generation.
8. Compare each digest, signer and single comment against project readback.
   Revoke all attestations and temporary grants. Prove each retired signer
   receives HTTP 403. Disable and uninstall both services, check for
   remaining processes and dirty work, verify guest identities and remove
   only those guests. See [migration](migration.md) before any pool transfer.

### Recorded Dev run

Tix evidence 3659 and 3661 records the isolated preflight and execution.
Both guests ran Codex 0.178.0 for version verification. The assignments
used deterministic Python 3.12.3 workers under systemd. No model was called.
The reviewer checked the artifact independently on a separate ordinary
task. Protected tasks do not support native detached review. The launching
SSH connections closed while work ran. This did not test a network outage.

| Assignment | Build ms | Review ms | Matching digest prefix |
|---|---:|---:|---|
| 1 | 1498.1 | 1773.7 | f4ccd05b3271 |
| 2 | 1458.1 | 636.0 | 877a87990410 |

The four tasks completed with one signed result each. Both stale writes
failed. All seven temporary signers lost read access. Both VMs were
deleted. The shared policy and retained pool were unchanged.
