# Terminal sessions

Use the local `tixology-agent-terminal` library from a trusted supervisor.
Select direct PTY mode for a child whose lifetime belongs to that supervisor.
Select tmux when a replacement supervisor must reconnect to an existing
terminal. Both modes trust processes running under the same operating
system account. Run mutually untrusted workloads under separate accounts
or in separate sandboxes.

## Start and observe

Choose a private state directory and a trusted absolute program path.
Keep credentials out of command arguments. Create a session with an
explicit terminal size. Use the delivery API for text and the interrupt
API for a control signal. A successful write tells you the terminal
accepted input. It cannot tell you whether the program acted on it.

Attach a read-only observer to inspect the terminal. Treat the contents
as sensitive, untrusted output. Detaching the observer leaves the child
running. Use process status for exit detection and a separate command
receipt for task completion. A prompt on screen proves neither.

## Recover a supervisor

Persist a tmux checkpoint as a secret. Write it atomically in a private
directory with mode 0600 and exclude it from logs and repository files.
On restart, resume the checkpoint and inspect the session before sending
input. If identity verification fails or the socket is unavailable, hold
the assignment for reconciliation. Never resend uncertain input or start
a replacement on the strength of a socket error alone.

A direct PTY cannot resume from a checkpoint. Keep its handle alive for
the lifetime of the assignment. Stop a tmux session explicitly when it
is no longer needed, then remove its saved checkpoint.

## Verify both backends

Use a terminal between 1 and 500 columns and 1 and 500 rows. Deliver
nonempty UTF-8 text up to 64 KiB per call. Line feeds are allowed.
Other control characters are rejected. No newline is appended.
If a write times out, part of the text may already have reached the
program. Inspect the assignment before retrying.

With tmux on PATH, require both backends and repeat the integration
tests against the compiled test binary.

```sh
cd crates/agent-terminal
export TIX_TEST_REQUIRE_TMUX=1
cargo test --locked
python3 - <<'PY'
from pathlib import Path
from subprocess import run
from time import monotonic

binary, = [p for p in Path("target/debug/deps").glob("terminal-*") if not p.suffix]
start = monotonic()
for _ in range(25):
    run([binary], capture_output=True, timeout=25, check=True)
print(monotonic() - start)
PY
```

Across 25 runs each on macOS ARM64 with tmux 3.6b and Ubuntu 24.04
ARM64 with tmux 3.4, all 50 suites passed. The combined elapsed time
was 8.05 seconds excluding compilation. The tests verify delivery and
resize using child-written files and check process exit separately.
