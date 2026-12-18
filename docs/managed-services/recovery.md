# Parking and replacing model sessions

Use a new assignment for recovery. Managed Codex and Sol threads are
ephemeral, and Claude runs with session persistence disabled. A native
session ID in a checkpoint identifies prior work for reconciliation. It
cannot restore a transcript. The replacement starts with a fresh signed
Tix brief, including when the worker or model changes.

## Before launch

Keep the queue, recovery journal and private authority files outside the
engine home and worktree. Use a private supervisor directory and restrict
access to the supervisor account. Never copy broker credentials into the
checkpoint. See [assignment setup](adapters.md) for the launch pins.

## Parking a worker

1. Stop scheduling turns. Retire the queue before taking its snapshot.
   Existing inbox handles must stop accepting input. Retain the IDs and
   digests of pending messages and any native delivery receipts.
2. Drain the engine and verify that its process group stopped. A missing
   group leader alone cannot establish this. For tools able to create
   their own session, use an external sandbox and check its lifecycle
   separately. Require positive isolation evidence for every previously
   started assignment, even on the same host.
3. Preserve the exact assignment, generation, worktree state, artifact
   digest and bounded progress summary. Treat progress as untrusted input.
   Keep the retired queue and checkpoint until reconciliation finishes.

## Taking over

A supervisor must establish that the former worker can no longer write,
verify current lease ownership and reconcile effects before releasing the
handoff. A timeout, an expired lease or an unreachable host alone cannot
establish that a process stopped. Quarantine a disconnected host until
it is fenced. Never use another host's numeric process ID to signal a
local process.

Check each pending intent against authoritative receipts. A submission
without a conclusive completion can have taken effect. Preserve that
uncertainty, even when the worker was replaced. Do not automatically
resend queued text or interrupted commands.

Use a fresh queue and engine home. Bind the signed authorization to the
prior assignment and generation, the checkpoint, the replacement
assignment and generation, and the new brief. Reserve the handoff once
through an authority shared by every candidate host. A local file alone
cannot serialize competing hosts. If a crash makes consumption ambiguous,
hold the handoff and inspect the authority's record before taking action.
The destination journal and queue remain reserved even on a denial. Never
delete them to retry a lost response. A crash after remote consumption can
require a new operator decision and a new destination.

## Integration and verification

Call `ManagedSession::enable_recovery` with a canonical 0700 directory and
the enrolled host ID before starting. On supervisor restart use
`reopen_recovery` on the same pinned assignment. Keep the original home,
worktree and executable in place until retirement evidence has been read.
Queue schema v2 adds the retirement record. Opening a v1 queue with this
version migrates it. A v1 reader cannot reopen a migrated queue.

Pass a nonzero artifact digest and at most 4,096 bytes of progress to
`suspend`. Only a checkpoint with `stopped` set records a verified sleep.
A draft with missing process evidence requires independent fencing.
Worktree verification includes HEAD, the index and non-ignored files,
with a 64 MiB aggregate file limit. Keep ignored build outputs out of
recovery inputs or verify them separately as artifacts.

Bind the checkpoint digest in the new claim's `recovery_from`. Increment
the assignment generation by one. Changing hosts requires a new lease
generation. Call `ManagedSession::recover_fresh` with the issuer-signed
handoff and brief. The trusted supervisor supplies `Settlement::consume`.
It must atomically reserve both the handoff ID and source generation
against current lease and grant state and require any indicated isolation
and reconciliation evidence. This library does not run a distributed
settlement service. The tests use a simulated authority.

Reproduce the tests with the three component commands in
[adapter verification](adapters.md#reproduce-the-checks). These exercise
queue retirement under contention, supervisor death, process group exit,
stale ownership, interrupted checkpointing, competing handoffs, worker
reuse and model changes with synthetic identities and local children.
