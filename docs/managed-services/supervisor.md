# Supervise work after the initiating session exits

Run the supervisor under a dedicated enrolled agent identity. Keep the
host service, supervisor journal and signing session independent of the
terminal that submitted the work. A trusted host supplies the clock,
current [lifecycle ledger](agentd.md) and revocation snapshot. Keep
the operator, approver, supervisor and target credentials separate.

Before dispatch, compare task requirements with public worker capabilities
and check the independent provider under its own account. Follow the
[supervisor setup guide](../supervisor-setup.md). Keep secret credentials
and controller endpoints out of lifecycle commands and signed journals.

## Route an event

Use [routing](routing.md) to wake the supervisor. Resolve the event and
its proof before calling `route`. An inbox notification alone cannot
authorize an action. Route proposals, dependency changes, worker failures,
stale work, review feedback, capacity alerts and operator instructions
to their configured handlers. Keep private payloads out of the event.
Pass the ID of the underlying record so the handler can recheck it.

Pin each action in the supervisor policy. Bind it to its trigger, target,
task, grant, audience, command, lease generation and approved choice.
The person reporting a failure cannot approve their own response. Get
an independent signed decision for the exact action. Do not use a new
command grant to resolve an uncertain older operation.

## Dispatch and reconcile

Use the [command client](commands.md) with the supervisor as issuer and
the worker as target. Give the supervisor read access to the task and
the specific command grant. The target needs the current task lease.
Run the [broker adapter](../../crates/agent-supervisor-broker/README.md)
inside the supervisor's signing session. Keep both executable and policy
under trusted directories. Protect the policy file with mode 0600.

The command record describes a request. Before executing a restart,
the target must verify the event, agent, agent generation, desired revision
and approved choice against the current ledger and the signed decision.
Do this while holding the lifecycle writer lock so the generation cannot
change between verification and the effect. A stale command must never
apply to a replacement worker. The generic command executor expects only
a choice and cannot handle this lifecycle payload. For a restart or specialist handoff, keep
the original [assignment custody](pool.md) until exit, revocation and
cleanup have been established. Never use a stale report as proof of exit.

If the supervisor loses a reply, read the original operation ID. Do not
send it again. Check the recorded grant, generation, target and payload
digest against the saved dispatch. Escalate uncertain effects to the
authorized operator. A new signing session may read the retained outcome
only while its grant remains live.

A valid response resets the consecutive failure count. Eight failed
result reads or an expired command with no final outcome stop automatic
polling. The trusted host may expose `recover_result` to an authorized
operator for one further read of that exact operation. This method never
submits a command. A hold before dispatch can be acknowledged without
discarding the journal entry.

## Drive the event loop

Each call to `tick` advances at most one action. Supply the live agent
ledger, current revocations and trusted Unix time in milliseconds. After
a restart wait for a fresh lifecycle report before expecting progress.
When the result is `Sleep`, set a timer for the returned deadline and
allow incoming events to wake the loop sooner. Sleeping requires no model
request. Keep the action's original operation ID across every restart.

The inbox retains up to 256 events, including acknowledged events.
Acknowledgment prevents repeat presentation while keeping the duplicate
check intact. Check capacity before accepting more work. Keep the original
journal and policy available while investigating any unresolved action.
See the [coordinator](../../crates/agent-supervisor/README.md) for the
operation limits and rotation procedure.

## Verify the broker path

Run with Rust 1.100.1 and the native and Worker build prerequisites.
The tests use disposable signing keys and local servers.

```sh
for engine in sqlite workerd
do
  PYTHONPATH=crates/native/scripts uv run --with rdflib==7.4.0 --with cryptography \
    python -B qa/managed_supervisor.py "$engine"
done
```

The fixture discards the submit reply and opens a new signing session
to retrieve the original record. A separate target identity accepts,
starts and finishes the operation. The fixture compares the final record
to a direct signed read, rejects a changed revision, verifies an empty
pending queue and checks denial
after revocation. It submits no command to a real host. On Apple Silicon
one such round trip took 630 ms on SQLite and 574 ms on local workerd,
excluding build, setup and revocation.

For the supervisor process crash, slow response, target generation and
capacity cases, run the following after a warm build on macOS.

```sh
/usr/bin/time -lp cargo test --offline --locked \
  --manifest-path crates/agent-supervisor/Cargo.toml --tests -- --test-threads=1
```

The nine tests took 3.64 seconds and used 54,853,632 bytes peak resident
memory including Cargo. The bounded cases cover 256 retained events and
two concurrent outstanding operations with eight failed reads each.
