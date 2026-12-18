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
