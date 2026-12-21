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
