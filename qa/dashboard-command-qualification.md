# Dashboard command history qualification

The acceptance receipt identifies source revision
`74060cb7b45dff6754fb12bf9986cb8b0cf6c793`. The original harness has Git blob
`6db06582fbfee85e4efbaecd120a59a135527f81`. The accepted bundle has SHA-256
`696c91089178cfa662550cf0f55a73866248c9cce0422b9d73dbf8a7aaf91885`.
The loopback hosts use base revision `d264cea1486d651b657f8c26c585348ca2a0b2e2`.

## Run on loopback

Install Codex CLI, Python 3.12 or later, a Rust toolchain with the locked
dependencies in its cache, Node.js 22 or later, and Chrome. Run this command
from the repository root.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 qa/test_dev_command_history.py --build-local
```

The test uses a temporary source tree, native SQLite store, Git checkout,
Codex database, activity outbox, and Chrome profile. It starts each Codex
exec process with the normal account home and a PTY on standard input.
The normal agent-turn launcher receives JSONL on a pipe. The test loads the
accepted 0.13.6 hook definitions with command-line settings. Codex sends
requests to a synthetic Responses provider on loopback.

The installed CLI requires a native profile for `session run`. The test builds
a debug CLI in the temporary source tree. This build accepts three public test
keys for the exact fixture project at an HTTP origin on `127.0.0.1`. It uses
the normal signing broker and the normal task, lease, and request code.
The signing broker removes the key from the child environment and keeps the
claim lease in memory. The test uses the native service from the base revision
without a source change. The test makes no changes to credential or Codex
configuration files.

The worker claims the first tix and runs the enabled, disabled, kill, and
reconnect cases. The reconnect relay forwards the signed command batch to
SQLite. It closes the HTTP connection after the service accepts the batch.
The test verifies that the launcher leaves the batch pending with a transport
error. It retries through the product outbox sender and compares the receipt
with the original. It checks that replay preserves every event ID.

The same worker then completes the first tix and claims the second tix in the
same signing session, checkout, and outbox. The initial provider request must
contain the current assignment marker only. Signed checks compare the record
IDs, run IDs, and claim generations. They also check access denials. Chrome
uses the real dashboard projection and a separate reader scoped to the first
tix. It checks the latest command, all nine redacted completions and their
exit codes, the mobile layout, and the denial for the second tix.

## Run on Dev

Use an authorized Dev claim and its original signing session. Use a verified
agent-turn installation with startup hooks enabled. Use a tix that can receive
synthetic command records.

```sh
python3 -B qa/dev_command_history.py "$plugin" enabled
python3 -B qa/dev_command_history.py "$plugin" disabled
python3 -B qa/dev_command_history.py "$plugin" kill
```

The default target is project `tixology` at `https://tix.dev.epiphytic.org`.
The HTTP fault and two-ticket matrix require the explicit loopback fixture.

## Qualification evidence

The new matrix test failed on the original harness with exit code 2 and
`argument mode: invalid choice: 'matrix'`. The unmodified base CLI rejected
the fixture key with `signing session requires a native Nostr profile`.
After the signed matrix passed, the new Chrome assertion failed with
`AssertionError: None != 9` before the browser path was connected. With the socket drop disabled in a
temporary harness copy, reconnect failed with
`no command batch was pending after a real socket close`. A second copy
substituted the first tix records for the second tix records. The assertion
for disjoint event IDs failed.

The green run on 2026-12-10 UTC took 64.010 seconds with the offline builds.
It used macOS 26.6 arm64, Codex CLI 0.175.0, agent-turn 0.13.6, tixology
0.1.0, Rust 1.96.1, Python 3.14.5, Git 2.54.0, Node.js 22.22.2, and
Chrome 158.0.8127.109. The test CLI SHA-256 was
`288d0e6d7106f83e86d992719a18fbcd24832ff5b5011fceb3a58a1834a90bf3`.
The native service SHA-256 was
`202de08e56d42ae540b90f22c56c5d6000dd47485f792e3e1019a6bda078792d`.

| Case | Launcher time, ms | Provider requests | Launcher tix HTTP requests | Case tix HTTP requests | New commands | Pending batches at exit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Enabled | 16,302 | 5 | 19 | 33 | 4 | 0 |
| Disabled | 5,294 | 5 | 15 | 21 | 0 | 0 |
| Kill | 2,325 | 2 | 16 | 24 | 1 | 0 |
| Reconnect | 4,565 | 5 | 17 | 36 | 4 | 5 |
| Second tix | 1,741 | 2 | 16 | 24 | 1 | 0 |

The enabled case sent four additional tix requests during the launch.
Both cases sent five provider requests. The launcher times include Codex
startup and hook execution. In the prebuilt repeat, enabled ran first and
took 15,564 ms. Disabled took 4,525 ms. A temporary copy with the order
reversed gave 15,537 ms for disabled and 4,465 ms for enabled. The first
launch took about 11 seconds longer in both orders.

Three HTTP responses were lost after commit. The outbox recovered in 125 ms.
Signed history took 20–27 ms, latest took 21–27 ms, and enriched status took
21–26 ms across the five cases. Batch replays took 21–29 ms. The test made
22 setup and access-check requests outside the cases. Chrome caused 14 tix
HTTP requests. It displayed the summary and history in 169 ms each.
The first tix retained nine rows. The second tix had one row. Six signed
cross-scope reads were denied.

The regression checks passed 11 Python command activity tests, 21 Rust
dashboard unit tests, eight Rust dashboard command tests with native SQLite,
and the existing Chrome dashboard fixture. The command activity profile
processed 4,096 commands and one coverage gap in 3.251 seconds.
The signed matrix and Chrome passed again in 32.688 seconds with prebuilt
binaries. In that run, recovery took 122 ms.

The independent Codex reviewer checked the loopback relay, receipt recovery,
process cleanup, hook settings, and Chrome read scope against the base and
the accepted harness. The final review had no blocking findings.

The live Dev browser check still requires a separate reader whose native
credential the standalone dashboard can open. The managed Dev worker also
needs a run on two authorized tix and a transport recovery check under the
deployed service. The loopback test uses two successive bound launches.
The managed worker pool and deployed Worker remain part of Dev qualification.
