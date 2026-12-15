# Live memory in assigned agents

Assigned Codex and Claude Code sessions can receive applicable project memory
through agent-turn. Start the assignment with a [logical memory session](memory-criticality.md)
configured in the launch environment. The launcher pins its selector and
the hook checks the verified public session returned by Tix against the native
host session. Reuse that logical session when resuming an assignment.

At claim startup the hook checks the ticket, its verified phase when available,
and paths declared by signed path policy. Before a read or edit with a known
file footprint it checks the affected files. Prompt submission and tool
completion give a running agent opportunities to receive memories published
after launch. Tool completion checks no more often than every five seconds.
Knowledge arrives as the complete actionable body with the memory ID,
criticality, publication and meaningful revision metadata, attribution, and
up to four compact evidence references.

The hook uses the [eligibility policy](memory-eligibility.md) for critical,
new and score-qualified memories. To change the policy, set
`TIXOLOGY_MEMORY_DELIVERY_POLICY` in the assignment launch environment to a
JSON object containing any of the three documented policy fields. For example,
`{"threshold":70,"decay_per_day":8,"brand_new_seconds":900}` requires a score
of 70 for ordinary notifications and treats publications under 15 minutes old
as new. Critical and new records still need relevance, current access, and
verified creator and editor attribution. Creator and meaningful editor sessions
are excluded from their own notifications at every criticality.

The hook rechecks the exact revision, relevance, lifetime, score and access
after it reads the memory. A shared private ledger limits output to one offer
per meaningful revision and logical session across startup, live, file and
resume checks. Each hook emits at most one memory, scans up to three 16-record
metadata pages, and performs at most one body read and one exact-ID recheck.
It carries unfinished lexical cursors to later hooks. A completed scan starts
again from the beginning on a subsequent check so that later insertions can
appear before the previous cursor. A failed scope check backs off for five
seconds. Current tool paths can start a different scope check immediately.

Optional memory and mandatory path policy are registered as separate hooks.
Memory emits additional context only. Signed path policy still determines
whether a tool can proceed. Hook failures leave the ordinary host event
running. OpenCode, Antigravity and clients without the supported hook events
can run the [eligibility command](memory-eligibility.md) and open a selected
item with `tix learn read MEMORY_ID --json`. Those commands can also recover
context after an interrupted hook response.

## Verification

Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest qa.test_memory_delivery qa.test_assignment_inventory`.
The installed-path fixtures copy the plugin to private temporary directories,
open a synthetic claim, simulate memory publication during the session, and
check delivery before file reads and edits. Their fake local CLI supplies
bounded metadata pages and authorized record responses. The fixture allows
only its CLI, process identity checks, and the read-only Git probe used to
locate the private notification state outside the repository.

On macOS, five fresh installs per fixture took a median of 2.52 seconds for
the ten Codex hook invocations and 2.30 seconds for the ten Claude Code
hook invocations. The five-invocation startup pagination and backoff
fixture took a median of 0.97 seconds. Each measurement includes isolated
plugin copying and fixture setup. These timings cover the installed hook
and fake local CLI. Production service latency is subject to the hook's
three-second CLI deadline.
