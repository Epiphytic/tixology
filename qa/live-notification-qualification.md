# Live notification qualification

The local fixture tests installed agent-turn hooks in Codex CLI 0.177.1 and
Claude Code 2.1.332 on macOS. The plugin archive comes from commit `94aae122`.
Each test uses a new host home and two temporary Git worktrees. The model
provider listens on loopback. The fixture supplies its own synthetic identity.
It records request counts, fixture marker order, text byte counts, and timing.
It does not retain request bodies, host identifiers, or credential values.

The host test uses a local CLI fixture for assignment checks, memory records,
and commit proofs. It publishes a synthetic record or a commit from the other
worktree after the first model request. The commit feed test uses synthetic
proofs. The separate commit producer fixture tests the real Git shim.
The signed service test uses disposable SQLite and workerd databases with
synthetic Nostr keys. It tests authorization, scope, creator and editor
suppression, score decay, expiry of explicit new state, and the critical
override. It also revokes access after a successful record read and checks
that the next record read and exact eligibility recheck return 404.

## Receipt order

| Case | Codex CLI | Claude Code |
| --- | --- | --- |
| Memory available on a declared path at startup | First request contains developer memory | First request contains user memory |
| Memory published after the first request | The continuation contains developer memory, then the tool result | The continuation contains the tool result, then user memory |
| Edit with applicable memory published after the first request | The edit completes before the continuation with developer memory | The edit completes before the continuation with user memory |
| Commit in the other Git worktree | The continuation contains developer commit context, then the tool result | The continuation contains the commit context in the tool result |
| On-demand control | An explicit lookup retrieves memory before the file tool | An explicit lookup retrieves memory before the file tool |

The tool can finish before the model receives optional memory. A notice in a
PreToolUse hook does not make the host sample the model again before executing
the tool. Mandatory signed path policy makes its own decision before the tool.
Use the claim startup path or an explicit lookup when the model must receive
guidance before its first tool decision.

Both installed hosts received synthetic eligibility responses with
self-attributed candidates. The fixture counts those candidates before it
returns the response. Each host suppressed critical and fresh records for
the creator and the last meaningful editor. The hooks made zero content
reads for those candidates. The commit origin session also received no
notice.
A peer session under the same fixture account received the relevant update.
An unrelated file and a different project did not produce a notification.
Two reads of the same protected file used one memory content read. Both hosts
resumed the same conversation with one copy of the original advice and no
second memory content read.

## Local measurements

Input tokens below count text in the model request with the cached
`o200k_base` vocabulary. These counts exclude provider framing, tool schemas,
cache accounting, and all output tokens. They are not billed token counts.
The time starts at the first provider request and ends at the continuation
that contains the file result. The on-demand control performs an explicit
read of the fixture memory before it reads the target file.

| Host | Case | Completed / attempted | Requests | Continuation time | Final request text growth | Eligibility and content reads |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| Codex | Automatic | 2 / 2 | 2 | 422 ms | 174 tokens | 4 and 1 |
| Codex | On demand | 2 / 2 | 3 | 598 ms | 90 tokens | 0 and 0, plus one explicit lookup |
| Codex | No lookup | 2 / 2 | 2 | 348 ms | 45 tokens | 0 and 0 |
| Claude Code | Automatic | 3 / 5 | 2 | 425 ms | 185 tokens | 4 and 1 |
| Claude Code | On demand | 4 / 5 | 3 | 600 ms | 76 tokens | 0 and 0, plus one explicit lookup |
| Claude Code | No lookup | 2 / 2 | 2 | 328 ms | 37 tokens | 0 and 0 |

The reported successful samples did not retry a model request. Two Claude
automatic runs and one Claude on-demand run reached their expected request
counts but exceeded the 25-second host exit deadline. The measurements
omit those incomplete runs. One separate Claude critical-editor isolation
run also reached both model requests and timed out. A fresh run passed. The samples do not estimate production model or service
latency. On the signed service fixture, 12 representative calls had median
latencies of 33.72 ms on SQLite and 14.80 ms on workerd. A 257-record workload
had medians of 37.35 ms and 19.47 ms.

## Reproduce

Run the unit and installed-hook fixtures.

```sh
python3 -B -m unittest qa.test_live_notification_delivery qa.test_memory_delivery qa.test_assignment_inventory
```

Run the host fixture with an installed Codex CLI or Claude Code. Use
`--revision 94aae122` to select the qualified plugin snapshot. Set `--host`
to the host under test. Use `--variant` to select the case. Add `--tokenize`
only when the local tokenizer cache contains the required vocabulary.

```sh
PYTHONPATH=qa python3 -B qa/live_notification_delivery.py --host codex --variant peer --revision 94aae122
PYTHONPATH=qa python3 -B qa/live_notification_delivery.py --host claude --variant peer --edit --revision 94aae122
PYTHONPATH=qa python3 -B qa/live_notification_delivery.py --host claude --variant resume --revision 94aae122
PYTHONPATH=qa python3 -B qa/live_notification_delivery.py --host codex --variant on-demand --revision 94aae122
```

Run the upgrade and rollback fixture. It starts the host at each of the
three steps in a single disposable home. Claude uses the same
`--plugin-dir` path at all three steps. Each run receives a memory publication
after the first model request. Both hosts read the file at all three steps.
Only the middle step sends memory to the model. The eligibility call counts
are zero, four, and zero, with one content read at the middle step.

The fixture compares the restored files with the initial files. It checks
byte equality and the permission modes observed on disk in the Codex
cache and the Claude plugin directory. Codex also compares the installed
bytes and executable bits with the extracted archive. The archive comparison
does not qualify permissions removed or normalized during extraction.
No persisted host trust changes are necessary. Use `--prior-plugin` to
run either host with the older archive and confirm that it completes the file
read without executing a memory hook.

```sh
PYTHONPATH=qa python3 -B qa/live_notification_delivery.py --host codex --upgrade-from 2eb30b9e --revision 94aae122
PYTHONPATH=qa python3 -B qa/live_notification_delivery.py --host claude --upgrade-from 2eb30b9e --revision 94aae122
PYTHONPATH=qa python3 -B qa/live_notification_delivery.py --host codex --revision 2eb30b9e --prior-plugin
PYTHONPATH=qa python3 -B qa/live_notification_delivery.py --host claude --revision 2eb30b9e --prior-plugin
```

Run the signed service fixture with `qa/memory_eligibility.py`. Supply the
local synthetic signer with `--signer`. Select a local native executable
with `--native` or a build-free local workerd configuration with
`--worker-config`. The test manages its own temporary database directory.

Only Codex CLI and Claude Code are qualified here. The model provider and
the assignment CLI in the host test are fixture services. The signed service
and real Git shim results are separate tests.
