# Assignment-bound model sessions

A supervisor creates one `tixology_agent_session::ManagedSession` per assignment. Use a
private queue directory, a dedicated writable worktree and a separate engine
home. Resolve executable paths first. Put the Tix binary, turn binding and
broker socket outside both the worktree and engine home. A group-writable
worktree or binary path fails validation.

## Starting a session

1. Record the HTTPS origin, project, task ID and path, grant and its branch,
   claim ID, lease generation, pinned revision, signer and execution brief
   digest in `ClaimBinding`. Include the worktree, Tix binary and plugin
   sources. Set the assignment's authority digest with `ClaimBinding::digest`.
2. Pin the engine, model, executable, home, plugin IDs and timeouts. Startup
   allows up to 120 seconds and a turn allows up to 1,800 seconds. Keep the
   native executable and plugin sources outside the worktree and home. The operator
   must be the live task grant issuer and distinct from the worker. Have
   that issuer sign `Brief::request()` with the exact assignment, a
   role prompt of up to 1,024 bytes, the Tix execution brief envelope of up to
   512 KiB plus 128 bytes for framing and an expiry in Unix milliseconds.
   The signature covers the authority digest and the complete brief.
3. Pass the private binding, broker socket and capability through
   `AuthorityConfig`. Only the Tix subprocess receives the broker environment.
   This assumes trusted processes under the same OS account. Use separate OS
   isolation for mutually untrusted workers.
4. Call `start` with the signed brief. The session checks the signing broker,
   signer, task grant, claim and unexpired lease before engine startup, before
   bootstrap and before each queued turn. Bootstrap compares the freshly
   fetched execution brief to the signed digest before sending the role and
   brief. A successful bootstrap completion opens the queue for delivery.

Codex and Sol use the Codex app-server protocol. Sol requires
`gpt-6.2-sol`. Both engines must confirm workspace-write isolation with no
extra writable roots, network access or implicit writes to /tmp or TMPDIR.
Local marketplace roots must declare the selected plugin in
`.agents/plugins/marketplace.json`. Claude uses restricted stream JSON with
a neutral startup probe. It receives the pinned subagent model and checks
reported assistant models, including subagent frames. Claude's home comes
from the isolated launch environment. Its inventory check does not enable plugin hooks.
A missing required receipt or unsupported capability stops delivery. Never
infer success from terminal output or elapsed time.

## Delivery and recovery

Call `enqueue` with a stable ID and up to 16,384 bytes. Reusing an ID with the
same bytes reports a duplicate. Different bytes conflict. The 256-ID limit
includes completed IDs. Pending text is private SQLite data. Completion
discards the text and retains its digest and receipts.

The owner calls `drive_next` at a turn boundary to deliver one FIFO item.
The call waits for native acknowledgement and completion. Before dispatch,
give producers a clone of `session.inbox()` so they can durably enqueue
while the owner waits. Each enqueue checks the database identity and
assignment pin. Only the owner drives turns.
Use `status` and `delivery` to inspect the result. After a lost response or
interruption, preserve the queue and reconcile held input before continuing.
Opening a queue does not reattach a native process.

## Reproduce the checks

Run from the checkout with a POSIX shell and Python 3. The fixtures supply
synthetic signing identities, a test broker socket and local protocol peers.
They require no provider credentials.

```sh
set -e
umask 0002
for component in agent-adapters agent-transport agent-session
do
  manifest="crates/$component/Cargo.toml"
  cargo test --locked --manifest-path "$manifest"
  cargo fmt --manifest-path "$manifest" -- --check
  cargo clippy --locked --manifest-path "$manifest" --all-targets -- -D warnings
done
python3 -B -m unittest discover -s qa -p test_split_qa.py
```

## Test a new OpenCode process

Use the `opencode` engine only with an explicitly configured disposable
loopback provider. Pin the IPv4 address and nonzero port in
`ClaimBinding.opencode_loopback`. Leave the other provider endpoint unset
and the plugin list empty. The signed claim must require no secrets.
Never pass the host login, broker capability or Podman socket to OpenCode.

The transport starts `opencode acp` with a new home. It verifies the
protocol version, session ID and selected model before it sends a prompt.
A new assignment needs a fresh process and a new session. An uncertain
turn requires reconciliation before any new delivery.

```sh
TIX_TEST_OPENCODE="$(command -v opencode)" cargo test --locked \
  --manifest-path crates/agent-transport/Cargo.toml --test opencode -- --ignored
```

## Check native clients on a warm container

Use a disposable Apple Silicon test host with Lima 2.3, rootless Podman
in the guest, Python 3.11 or later on the host, crane and the Rust
`aarch64-unknown-linux-musl` target. Set `IMAGE` to the absolute path of
a verified Debian 13 ARM64 cloud image. Keep the archive in a private
scratch directory. The fixture downloads a digest-pinned Python base image
and verifies the Codex 0.178.0 and OpenCode 2.4.6 archives. Provisioning
uses the guest network. Model responses come from the fixture inside
the network-disabled container.

```sh
set -eu
umask 077
scratch="$(mktemp -d)"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$(rustc --print sysroot)/lib/rustlib/aarch64-apple-darwin/bin/rust-lld"
cargo build --locked --release --target aarch64-unknown-linux-musl \
  --manifest-path crates/agent-transport/Cargo.toml --example warm_probe
probe=crates/agent-transport/target/aarch64-unknown-linux-musl/release/examples/warm_probe
python3 -B qa/test_warm_fixture.py
python3 -B qa/warm_rootfs.py "$scratch" "$probe"
TIX_TEST_WARM_ROOTFS="$scratch/fixture.tar" TIX_TEST_LIMACTL="$(command -v limactl)" \
  TIX_TEST_LIMA_IMAGE="$IMAGE" TIX_TEST_LIMA_PODMAN=1 cargo test --locked \
  --manifest-path crates/agent-localvm/Cargo.toml --lib \
  recovers_real_owned_guest -- --ignored --nocapture
rm "$scratch/fixture.tar"
rmdir "$scratch"
```

The test runs two tickets per engine. It checks distinct process and
session IDs and requires a completed turn for every ticket. The fixture
uses synthetic prompts. It does not grant access to a live provider.
