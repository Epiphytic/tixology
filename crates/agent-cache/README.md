# Prepare material for an assignment

The supervisor opens a private, owner-only cache directory on a local
filesystem. Keep the directory and its parents under supervisor control.
Place it outside the guest, worktree and worker home. Do not mount the
store in a worker or give a worker the supervisor's OS identity.

Use a key with the project, trust domain, architecture, toolchain
digest, lockfile digest and material kind. Select one kind for each
prepared object. Dependencies, compiler data, Git objects and reviewed
build artifacts have separate kinds. Resolve the key from authorized
assignment data. Use a reviewed size and content digest for each object.
Obtain those values before the fill.

Call `Cache::prepare` with a trusted fill function. Give the source
operation a deadline. The default lock wait is 30 seconds. Use
`prepare_until` to supply the lock wait deadline. Write only the reviewed object. The preparation
store does not collect the host environment, configuration, checkout
or credentials. Use a separate source operation for private credentials
and keep them out of the resulting object.

The supervisor verifies size and digest before publication and on every
read. Concurrent compatible preparations share one fill. A failed fill
leaves no readable cache entry. A corrupted entry returns an error and
requires supervisor review. The size limit is 16 GiB per object. Manage
disk capacity. Stop all processes that use the store before removing
abandoned `.tix-cache-staging-*` files or evicting entries. Keep each
`.lock` file and its inode for the lifetime of the active store. To
reclaim all lock files, retire the store and create a new one while the
supervisor is offline.

Use the returned file descriptor to copy the bytes into the assignment.
Do not expose the cache directory itself. Install a mutable compiler
cache in the assignment workspace if required. Apply the provider's
authorization and cleanup checks before allocating or copying any data.
The cache module supplies the preparation and reuse operation.

Run `cargo test --locked -- --nocapture` in this crate. The loopback
fixture downloads a 1 MiB object, prepares it again without a download,
then changes the lockfile key and downloads it again. Eight concurrent
preparations in a separate fixture publish one result.
