# Codex plugin release selection

On Codex CLI 0.177.1, a release-specific marketplace alias can select a
reviewed agent-turn package before startup in the same Codex home. It uses
a separate package directory and separate hook trust entries. An existing
session can continue to use the original package. The fixture verifies the
package files and executable bits before and after the test. It also
verifies the native hook source, trust state, and completion receipts.

A second version directory under the original marketplace is different.
When the fixture adds version 0.12.0 next to version 0.11.0, a fresh app
server selects version 0.12.0 even though the Git marketplace ref still
points to 0.11.0. Its hooks require approval. An invocation-local trust
override for the inspected hashes does not cause the canonical staged
hooks to complete in this test. A cold resume of the old conversation
also selects 0.12.0 and fails both hooks. The already running session
completes both hooks from 0.11.0.

Keep a staged release outside the original marketplace cache. Use a
release-specific alias to select a reviewed package before discovery.
Keep both packages until their sessions and retained handoffs finish.

## Launch boundaries

| Boundary | Evidence and handling |
| --- | --- |
| Fresh interactive Codex | A new local TUI process accepts the alias before the first prompt. The command witness records one successful PostToolUse and Stop from the alias. |
| Fresh local `codex exec` | A new process accepts the same alias. The model turn and both hook commands complete. |
| Fresh local app server | A new app server lists the alias hook manifest and trusted hooks before it starts the thread. Both receipt source paths match that manifest. |
| Desktop app or shared daemon | This test covers the native app-server executable on its stdio transport. It does not establish whether the Desktop app or an already running daemon applies a caller's options before thread discovery. Defer adoption when the process and its effective options cannot be verified. |
| Managed worker | The worker's option translator passes the alias to a real app-server preflight. The preflight lists the alias hook source and trusted state. The test does not run the signer or launch a claimed ticket. |
| Exact resume | Use the recorded session ID and the original release selection. A cold resume completes both original hooks when the staged release is available only through its alias. Discovery of a newer canonical package fails this control. |
| Compaction | Compaction continues the existing session. Retain its release and verify its reset hooks against that release. This fixture does not drive a model compaction. |
| Retained handoff | A new process can still own an existing assignment or pending delivery. Retain the release until signed predecessor state and pending delivery are reconciled. An empty process list does not prove this state. |
| Incompatible host or unclear ownership | Defer if the host cannot select or report the required package, the launcher cannot identify the owning home and session, or a required receipt cannot be verified. |

A fresh eligible launch creates a new local conversation. It has no resume
ID, compaction request, unresolved handoff, or foreign host owner. Its
capability check must complete before hook discovery or before a managed
worker claims an assignment. A second prompt in an existing app server
does not establish a new process or new configuration.

An operator marketplace pin is an explicit update choice. Preserve it
until the operator changes it. A temporary compatibility hold records the
original ref, the active package and why it must remain available. Release
that hold only after the dependent sessions and handoffs are settled. The
matching Git ref holds the marketplace checkout in this fixture. The
native resolver can still select a different version already in the
canonical cache.

## Observable states

| State | Evidence |
| --- | --- |
| Staged | The release identity, package bytes, and executable bits match the approved archive. The original marketplace still selects the old release. |
| Waiting for review | The intended alias lists the expected source and the new hook hashes require review. It has no successful activation receipt. |
| Active | A fresh eligible launch selects the reviewed alias. Native discovery and successful required hook receipts name that release. |
| Deferred | A launch has an exact resume, a retained handoff, an unsupported host, or unclear ownership. The relevant receipts record why the launcher keeps the old release. |
| Rollback | Future launches return to the previous selection. The previous package is verified and its hooks complete. A live session keeps its original package until it exits. |

The installer defers a shared cache update while a process uses that home.
It does not hand off a deferred update to fresh-launch logic. This fixture
copies a verified candidate into each test location. Those copies exercise
discovery and runtime behavior without an installer or a native marketplace
upgrade replacing the cache. The alias selection and review evidence are
supplied explicitly for each eligible launch.

## Reproduce

Run from this checkout with Python 3. The frontend tests passed on Codex CLI
0.177.1 and 0.177.4. The fixture uses
archives `82d07ad89dd72470edb2e7747e799fc243e345a2` and
`3e9041e2c0cb5aacbc15941ac00ba99dced5a0af`. It uses a disposable home, a
local Git marketplace, and a loopback model that invokes only the
fixture's read-only command. The fixture checks the home and XDG paths
before launch. It uses a disposable file credential store without user
credentials. Interactive startup may set other fixture preferences.
The proof checks that the hook, plugin, and marketplace settings are
unchanged by the alias launch.

```sh
PYTHONPATH=qa python3 -B qa/codex_staged_discovery.py --frontends
PYTHONPATH=qa python3 -B qa/codex_staged_discovery.py --require-canonical-adoption
```

The second command is a negative control. It exits 1 when a fresh launch
cannot complete both hooks using the canonical staged version. The JSON
report gives hook receipts and source paths relative to the fixture cache.
Timing includes native process startup and synthetic tool execution.

Three independent homes gave a median canonical discovery time of 31.39 ms
and a median reviewed-alias tool turn of 2,392.80 ms. Discovery ranged from
29.74 to 32.45 ms. The alias tool turn ranged from 1,011.71 to 3,175.30 ms.
The complete frontend run also verified one PostToolUse and Stop for each
of the interactive and exec processes. Its only unrelated configuration
change was the synthetic TUI preferences.

Repeat the base fixture three times to collect comparable values.

```sh
for trial in 1 2 3; do
  PYTHONPATH=qa python3 -B qa/codex_staged_discovery.py
done
```
