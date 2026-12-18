# Local VM provider

`LocalVm` adapts a trusted local hypervisor transport to the managed
capacity ledger. The reviewed definition pins the permanent host identity,
image bytes, guest resources, expiry, network mode, and optional read-only
exports. Each allocation is one ephemeral guest on that host. The ledger
provides signed provisioning authority, cost and concurrency limits, and
independent guest enrollment.

Use `Definition::provider()` to register the exact reviewed definition with
the ledger. `LocalVm::open` allows exact inventory reconciliation and
disposal even when the original image is missing. Before creation,
`LocalVm::prepare` verifies and snapshots the image and each explicitly
approved mount. Preparation uses bounded streaming reads. Mounts can
expose only named regular files from a separate private export directory.
They cannot use absolute mount source paths, traversal, symlinks, or
hardlinks. The private export root must be separate from both the effective
user’s account home and any configured `HOME`, including their ancestors
and descendants. An environment override cannot bypass the account-home
check. The adapter passes anonymous read-only file
descriptors and fixed guest paths below `/mnt/tix`. It passes no ambient
host environment, credential files, or home directory. Operators must
keep private data out of the explicit export allowlist.

Networking defaults to disconnected. The only other mode is an isolated
guest-only segment. The hypervisor must enforce this configuration, use a
fresh writable overlay scoped by the ledger's create token, and attest
the exact isolation settings and boot readiness. The guest can be marked
usable only after a separate, valid host enrollment signature. Hypervisor
records and ownership tags must persist across reboot.

If a boot reply is lost, use a signed reconciliation against the
original create token. A guest that has yet to attest readiness remains
pending. Boot and drain verification require the reviewed isolation
settings. Once the ledger has confirmed a scoped drain, disposal can
clean up a guest whose isolation later drifted. The adapter checks the
exact immutable host, ownership fence, guest ID, create token and its
overlay, and verified quiescence. The transport must atomically recheck
immutable identity and quiescence at dispatch and confirm both the guest
and its writable overlay are gone. Unrelated guests, missing inventory pages and
partially removed guests do not qualify as proof of disposal.

The crate supplies the operation mapping and tests against a simulated
hypervisor. It does not invoke a host manager, create a live guest, or
change any permanent host state. A production transport is responsible for
enforcing expiry and isolation, honoring all deadlines, and proving
terminal results for exact tokens and immutable guest identities.

```sh
cargo test --locked --release --manifest-path crates/agent-localvm/Cargo.toml \
  profile_32_mib_images -- --ignored --nocapture
```
