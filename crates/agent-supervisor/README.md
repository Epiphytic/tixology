# Agent supervisor

The supervisor runs under the ordinary enrolled `AgentLedger` lifecycle. A
trusted host adapter opens its private journal and supplies the current
ledger, clock, and complete revocations. The policy pins the supervisor's
ledger identity and generation, broker issuer, and independent signing
authority. The adapter must keep the broker credential for that pinned issuer
and use only the real enrolled host ledger for `Live`.

## Run loop

1. Call `Supervisor::create` once in an owned mode `0700` directory. Reopen the
   same journal and supply the same policy when the supervisor restarts.
2. Read the authorized backlog at startup, periodically, and after a wake.
   Attach the signed proof and call `route` for each proposal, dependency
   change, agent failure, stale work alert, review feedback item, capacity
   alert, and user instruction. A wake only prompts a new backlog read. Send
   user instructions through a principal pinned for that topic. The journal
   retains typed references. The adapter resolves reference content using
   the appropriate Tix permissions.
3. Use `pending` for the inbox and `acknowledge` after handling an item. For an
   effect, select a pinned action and obtain its independent signed `Approval`.
   Each approval names the event and action and binds the event digest with its
   publisher, the complete policy digest, worker generation and revision, and
   deadline. Startup choices and broker principals, task, grant, command, and
   lease generation come from the policy. A restart also requires a separate
   signed `Delegate` proof over the exact specialist and startup choice.
4. Call `tick` with the current live context and a bounded `Broker` adapter.
   It requires a fresh report from the ordinary supervisor lifecycle and
   verifies the approved worker's generation, revision, and desired state
   before a first dispatch. Follow `Tick::Sleep` for the next periodic check.
   The adapter uses the dispatch's exact operation ID for signed submission
   and result calls. The interval between broker calls persists across
   restarts. The adapter must apply a deadline and return a typed failure if
   it cannot verify the reply.

`Event::payload`, `Approval::payload`, and `Approval::delegation_payload`
provide the exact payload bytes for signing. Use a managed `Command` envelope
with the pinned stream, sequence and cursor sequence `1`, and the event ID as
both correlation and operation key. Create each proof with a direct grant
from the trusted root and the required permission. Inbox entries use `Message`.
Approvals use `Lifecycle` for start or restart, `Execute` for a command,
`Delegate` for delegation, and `Message` for escalation. The approval may not
come from the item publisher, supervisor, or command target.

## Specialist receiver

Each dispatch carries a digest-bound `TargetPayload` with `choice`, `event`,
`agent`, `agent_generation`, and `desired_revision`. Immediately before acting,
the receiver fetches an authenticated `Running` receipt for the exact
operation using its pinned project, task, and target principal. It supplies
that receipt, the authenticated request scope, the current trusted clock, and
the host's current enrolled ledger to `Policy::verify_target`. The action name
comes from the receiver's local policy. Verification checks the exact policy
pin, operation and payload digest, deadline, and current worker generation,
desired revision, and assignment. A failed worker can have absent telemetry.
The receiver uses the current ledger decision for that worker.

Apply any lifecycle effect under the host's lifecycle serialization and with
a separate operator-signed `AgentControl` matching the verified fence and
approved choice. The command payload supplies the verified choice and fence
for that check. Pass the choice to the corresponding trusted local handler
after authorization. The host daemon applies the signed lifecycle control in
sequence and persists its decision. Keep validation and application fenced
against other lifecycle changes so a stale verification cannot authorize a
later effect.

## Interruption and capacity

The journal commits its dispatch fence before the broker call. Reopening a
fenced action performs only result calls for the same operation, even if the
first call stopped before the broker received it. Broker absence, refusal, or
failure is insufficient to authorize a second submission. Result calls are
paced and held after eight consecutive unresolved reads. A valid ongoing
receipt resets that count. A paced read at or after the deadline that yields no
definitive outcome leaves the action held. A mismatched receipt or
broker-reported unknown outcome also holds it. An explicit operator invocation of `recover_result`
can make one paced result read of a retry-limit or deadline hold. The trusted
adapter must authorize that invocation locally. Use the original operation
ID for any external custody investigation.

A hold recorded before submission due to revoked authority or a changed
target can be acknowledged in the inbox. The journal retains the hold and
operation ID. Keep the journal on durable local storage and protect it from
deletion or rollback. Keep the input credentials, revocation source, clock,
and network adapter in the trusted host boundary.

The journal retains up to 256 events for a pinned stream generation, including
acknowledged entries. Full journals report `Capacity` and preserve all fences.
Before rotating, stop delivery to the old generation and drain every item and
its effects. Outstanding or held actions block routine rotation. Preserve the
old journal and settle those exact operations with the independent authority
first. Once drained, retain the old journal for audit and enroll a new stream
generation with new signed grants in a fresh private journal. Keep delivery
fenced against the previous generation and carry forward unresolved input at
its source until acknowledged. Never reset a journal or reuse its generation.
