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
