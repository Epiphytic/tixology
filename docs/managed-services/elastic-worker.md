# Verify a disposable worker image

Use only the local simulator. There is no vendor credential or live model
endpoint in this procedure. The controller runs on Apple Silicon with
Lima 2.3.0, GitHub CLI with attestation access, crane, uv, Python 3.11 or
later and Rust with the `aarch64-unknown-linux-musl` target installed.
The build script uses Zig 0.14.1 for the cross-compiled SQLite dependency.

Run from a trusted, clean checkout. Supply a new private output directory.
The ARM64 Linux Tix v1.45.0 input is intentionally fixed for this fixture.
The builder checks its published SHA-256 and verifies GitHub provenance for
the exact source commit, official release workflow, main ref and self-hosted
runner. The [warm fixture](../../qa/warm_rootfs.py) pins the base image,
Codex 0.178.0 and OpenCode 2.4.6. The local probe and bootstrap are locked
source builds. Their hashes, the compiler version, checkout revision,
controller digest and resulting archive digest are recorded in the manifest.

```bash
set -eu
python3 -B qa/test_elastic_image.py
bash qa/build_elastic_image.sh qa/target/worker
```

Review the build and preserve the printed manifest digest outside the bundle.
Set `APPROVED_MANIFEST` to that trusted digest. Set `IMAGE` to the absolute
path of the [pinned Debian image](warm-capacity.md#repeat-the-local-benchmark).
Never approve a replacement manifest merely because it accompanies the worker.

```bash
python3 -B qa/elastic_guest.py "$IMAGE" qa/target/worker \
  crates/agent-bootstrap/target/release/tix-agent-bootstrap "$APPROVED_MANIFEST"
```

The launch path verifies the manifest, components and image before boot.
A private Lima namespace has no host mounts, SSH agent forwarding or proxy
inheritance. Guest setup requires package mirror access. The worker container
has only loopback, a read-only root and a private tmpfs. Generate its key
inside that tmpfs after boot. Keep the controller key outside the guest.
Transfer the public pins over the trusted launch channel. The controller
signs a fresh challenge. The worker verifies the component bytes, signs
readiness and durably consumes its single use before replying. The fixture
verifies the response and rejects a second attempt. The controller's
`verify` operation is read-only.

For admission, use `enroll` with the matching private provider policy, ledger,
and authorization. Bind the operation nonce to the challenge nonce and the
controller to the grant issuer. Only one initial enrollment may consume a
created allocation. The [integration tests](../../crates/agent-bootstrap/tests/bootstrap.rs)
exercise the separate provider transaction and concurrent attempts. A valid
readiness response alone grants no work or model access.

On drift or a lost proof, quarantine the instance and reconcile its exact
identity. Retire its key. For rollback, verify the earlier approved manifest
and matching controller, launch a new generation, and issue a fresh challenge.
Never snapshot a running worker. Preserve only the immutable pre-boot archive.
If teardown fails, inspect the printed private Lima namespace and remove only
the matching disposable guest after checking ownership. Keep provider
credentials, signing keys, project content and ticket inputs out of all
future image builds. Review the [simulator setup and limits](../../crates/agent-cloud/README.md)
before changing any capacity policy.
