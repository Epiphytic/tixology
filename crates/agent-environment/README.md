# Prepare an assignment workspace

Resolve the isolation policy from trusted inputs before selecting an
environment. Use the provider lease and the assignment generation from the
pool to create a `ReservedAssignment`. Keep its custody with the trusted
supervisor. Serialize actions for this reservation. Revalidate after
reopening the ledger. Release the exact lease after the assignment exits
and the workspace cleanup is verified. An uncertain result keeps the lease.

Use `local` for a process checkout or an independent clone of a pinned Git
revision. Keep the source and private workspace roots under supervisor
control. Call the workspace finish procedure after the local process exits.

Use the exact provider guest lookup with `vm` or `container`. A VM reserves
the full environment. The container uses the image ID in the compatibility
record and a fresh, bounded workspace at `/workspace`. Keep the Lima
namespace and Podman control outside the container. Use `exec_container`
for a bounded command and verify exact container removal before release.
Guest provisioning and receipt handling belong to the provider.

Use `prepare` to obtain a verified material descriptor. The supervisor
derives the cache key from the reserved compatibility record and approved
host architecture. Keep the cache directory outside the workspace.

## Choose the boundary

| Mode | What the next assignment can reuse | What the supervisor must do |
| --- | --- | --- |
| Process | The same verified checkout at the same revision | Use a single slot. Verify process exit and call `finish` before release. |
| Worktree | The trusted source and prepared material | Use a new independent clone for each assignment. Finish each clone separately. |
| Container | The guest and the approved image | Start a new container with an empty workspace. Verify removal by ID and operation. |
| VM | The approved base image | Provision a new guest with a unique ID. Stop and dispose of the guest through the provider. |

Use process and worktree modes only for trusted code. The local checkout
does not isolate processes that run under the same user. A process checkout
requires an unchanged Git metadata digest. Even a benign rewrite can prevent
reuse. Preserve the checkout for inspection if the digest changes, the
checkout is dirty or the active marker remains after an interruption.

Pass the ledger to each reservation operation. The ledger serializes the
operation with release of the same slot. Keep the lock files beside the
ledger. Do not delete them while the ledger is in use. If the slot is busy,
retain the reservation and reconcile the active operation before retrying.
Independent slots can run commands concurrently.

An existing registration without proof of zero prior use cannot
serve a VM assignment. Retire it and provision a fresh guest.

## Check container resources

Use the registered slot count for the entire guest. The supervisor reserves
one quarter of the guest CPU and memory. Each slot gets an equal share of
the remainder. For example, a guest with 4 vCPUs, 2048 MiB and 2 slots
allows 1.5 CPUs and 768 MiB per container. Each workspace uses at most
one quarter of that memory or 256 MiB, whichever is smaller. In this
example the workspace limit is 192 MiB.

Require a rootless runtime that reports the approved CPU, memory, swap
and mount settings. Do not start work after a failed check. Preserve
the operation ID so that the supervisor can inspect the container
and reconcile the result. Guest expiry prevents new commands. The
supervisor can still remove the exact container after expiry.

Lima permits concurrent workspace commands. Container start, inspection
and removal need exclusive access. These operations can return no result
while any command is running. Wait for commands to settle and check the
exact guest and container again. An absent result does not prove removal.

## Run one unprotected assignment in a warm container

Use `ReservedAssignment::execute_warm` only for trusted process or
worktree assignments. Pin the container image, the engine and the guest.
Use the signed brief's assignment ID for the reservation. Use the signed
request envelope digest for the assignment generation. Increase the signed
numeric generation for every use of the slot.

Issue a separate claim, grant and broker capability for each assignment.
Keep them in the supervisor. The supervisor verifies live custody and
requires secret readiness to report `not_required`. This implementation
supports disposable loopback providers only. Use `127.0.0.1` and sign
the exact provider port. Leave the plugin list empty.

The image must reap exited children. Its fixed assignment program receives
the public digest and isolation mode as arguments. Standard input carries
at most 65,536 bytes of JSON with the generation, digest, engine, model,
provider port and approved prompt. Start the client in a fresh home.
Return a successful handoff only after output is safe and the working
directory is clean. The example runner accepts only an empty workspace.

Persist the matching receipt in the settlement callback before returning
success. A receipt with `cleanup_pending` set means settlement succeeded
but cleanup still needs verification. Preserve the lease and reconcile the
original operation. Never resend a settled turn. An absent receipt also
requires investigation. Check for live children and unsettled output.
Release the lease only after independent cleanup confirmation.

See the [qualification procedure](../../docs/managed-services/adapters.md).

## Return a managed slot to service

1. Before launch, call `Pool::environment_cleanup_binding` with the
   accepted claim, reservation and isolation mode. Check the host generation
   and signer against the trusted host registry. Have the operator sign
   the binding and call `Ledger::bind_environment_cleanup`. Ordinary
   release cannot clear this reservation.
2. Persist the accepted output and the exact `output_sha256` from
   `WarmCompletion`. Do not compute the digest from a new serialization.
   Finish activity delivery and revoke the assignment grant. Stop all
   assignment processes. Keep the supervisor outside the container.
3. If the controller stopped after settlement, read the durable result.
   Use the operator-signed settlement with `recover_warm_cleanup`.
   Verify the same guest, container, slot, generation, isolation mode,
   assignment digest and output digest before resuming cleanup. Do not
   run the agent again. Preserve unexpected files. Keep the slot on hold
   if a child is alive or settlement cannot be verified.
4. Verify the checkout and removal of the private home, credentials and
   sockets. The host and operator must sign the same `CleanupEvidence`.
   Submit both signatures to `Ledger::settle_environment_cleanup`. Its
   callback can run again after a restart. Check the recorded result
   without repeating delivery.
5. Finish the pool claim with its own signed completion, revocation and
   cleanup proofs. Release of the environment alone does not clear the
   pool claim. After an interruption, reconcile each ledger separately.
   An identical completed cleanup returns `AlreadyReleased`.

Use `release_never_started_environment` only when both signers can prove
that no assignment started, the grant is revoked, activity is settled and
no resources remain. Once startup enters the protected execution path,
missing output requires investigation. Never invent an output digest to
release the slot.

The workspace check requires an empty work directory. Export and settle
changes before the runner returns. The supervisor may remove only the
expected private home, temporary directory and empty working directory.
If a controller stops during removal, resume only with the same cleanup
intent. An expired guest cannot return to service. To retire a guest with
an obsolete container profile, inspect the exact operation and container
identity and verify removal before disposing of the guest.

For an accepted pool assignment, use `pooled_warm_binding` to obtain
the exact cleanup binding, then pass its operator approval to
`execute_pooled_warm`. The execution gate compares the task, path, signer,
grant, claim ID and generation with the Tix authority binding. Keep the
returned handoff and raw output digest for `recover_warm_cleanup` and
`release_warm_after_cleanup`. For terminal abandonment, obtain independent
operator and host signatures and call `abandon_warm_guest` only with the
exact guest lookup. The provider retires the guest after verified disposal.

## Pick up a warm assignment

Call `pickup_warm` with the ready ticket, the trusted requirements and the
provider ledger. The pool checks the queue order and host grant before it
checks for a compatible warm slot. A cold or prepared provisioning offer
does not authorize a task claim. Finish provisioning and enroll the
environment before retrying pickup.

Store the token-free `WarmPlacement` with the coordinator's recovery data.
Call `reserve` with the accepted pool claim and its signed brief. The provider
rechecks the exact slot, fingerprint, resources and limits. If that slot is
no longer available, the pool holds the claim for reconciliation. Use the
original work ID and the stored placement after a restart.

Obtain the operator's cleanup approval for the exact reservation. Call
`execute` with the live authority and the approved brief. Release capacity
only through the signed cleanup procedure. Read the placement plan for the
selected reason, cache state and queue delay.
