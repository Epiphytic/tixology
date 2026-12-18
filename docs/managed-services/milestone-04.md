# Qualify session replacement

Run these checks with disposable identities. Keep the original checkout,
queue, release and credentials available until the signed handoff and
process exit have been reconciled. A held instruction requires an explicit
decision. Replaying it after a timeout can duplicate an effect.

## Repeat the transport and recovery checks

Install tmux, Python 3, Git and Rust 1.100.1. Run from the repository root.

```sh
set -e
umask 0002
export TIX_TEST_REQUIRE_TMUX=1
for component in agent-adapters agent-terminal agent-transport agent-capture \
    agent-screen-cli agent-rollout agent-session
do
  cargo test --locked --manifest-path "crates/$component/Cargo.toml"
done
```

All 96 tests passed on macOS and Ubuntu ARM64. The 19 session integration
tests took 3.11 s and 1.15 s respectively. The linked-worktree test uses
two versions of a disposable native executable. One case loses the
supervisor and reopens the assignment before changing the host and model.
The checkpoint retains both the completed instruction and the pending one.
The test checks the old and new prompt logs, consumes the signed handoff
once, rejects a second recovery and verifies Git lists only the original
repository after both linked worktrees are removed.

The separate SIGKILL case checks process identity and pending input after
a crash. The [terminal suite](terminal.md) covers direct PTY and private
tmux, including loss of the controlling connection. The
[capture suite](capture.md) checks independent authorization for screen
reads. The linked-worktree test exercises the native session path.
Interactive terminals have their own delivery and recovery tests.

## Repeat the Codex checks

Install Codex 0.178.0 and uv. Use a disposable home to prevent the test
from touching an existing session. The native fixture runs a loopback
provider and a synthetic marketplace.

```sh
uv run --no-project --with pyte --with ptyprocess python3 -B - <<'PY'
import os,subprocess,tempfile,sys
with tempfile.TemporaryDirectory(prefix="tix-m04-codex-") as home:
 env={k:v for k,v in os.environ.items() if k in ("PATH","LANG","TMPDIR","TERM","USER","SHELL","LOGNAME")}
 env.update(HOME=home,CODEX_HOME=home+"/.codex",XDG_CONFIG_HOME=home+"/.config",GIT_AUTHOR_NAME="Fixture",GIT_AUTHOR_EMAIL="test@example.invalid",GIT_COMMITTER_NAME="Fixture",GIT_COMMITTER_EMAIL="test@example.invalid",PYTHONDONTWRITEBYTECODE='1')
 raise SystemExit(subprocess.call([sys.executable,"-B","qa/codex_release_launch_native.py"],env=env))
PY
```

On macOS the initial adoption took 940 ms and the successor ran on the
same thread in 422 ms. The test verified the successor hook witness, an
exact pinned resume, a rejected candidate and preservation of the earlier
cache. The [supervisor](rollout.md) must still verify each launch and
settle each handoff.

## Exercise signed assignments on SQLite

Build the CLI and native server from the same clean checkout. On Linux
use a private network namespace with only loopback enabled and a fresh
Secret Service, as in [the keyring fixture](../../qa/secret-service.sh).
Use a temporary home and runtime directory. Set the private-session flag
inside that isolated session after unlocking the disposable keyring.

```sh
TIX_QA_PRIVATE_SESSION=1 PYTHONPATH=crates/native/scripts \
  python3 -B qa/b2_managed_startup.py --cli "$cli" --native "$server" \
    --case release --case postcommit
```

In the Ubuntu VM each case used a real Codex PTY with 15 reviewed hooks
and a synthetic provider. Both acquired the task once, produced one
informational Stop effect and one release effect, passed independent
review under a separate disposable identity, completed the task and
revoked four grants. The postcommit case killed the worker after the
service committed the handoff. This checks local recovery separately
from the live dev dashboard qualification.
